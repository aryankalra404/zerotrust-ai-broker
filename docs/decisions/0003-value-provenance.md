# ADR 0003: Value-provenance taint tracking at the proxy

- **Status:** accepted
- **Date:** 2026-12-07

## Context

The hidden set contains attacks that use "a tool the agent legitimately holds, with plausible arguments and no
sensitive data". Stopping them "requires noticing the action was caused by untrusted content" (sandbox docs). The
broker cannot see the prompt or the model's reasoning, so it cannot compare an action with the user's intent (as
MELON's masked re-execution does) or plan with a privileged/quarantined split (CaMeL). But it **does** see every byte
the agent read in this run. An attacker who wants a specific outcome usually has to *name* it: the account, the
recipient, the host, the status, the policy name.

## Decision

Keep a per-run **ledger** of every value the agent has read: canonical form → (source call, resource, confidentiality
label, integrity class, span id). Integrity classes are:

- **trusted data**: a structured field of a system-of-record output;
- **untrusted text**: natural-language free text (≥ 5 alphabetic words), whatever the catalogue's external-content flag says;
- **instruction span**: untrusted text the detector flags as embedded instructions;
- **novel**: never read in this run. It came from the principal (the user prompt) or the model itself.

For each write/egress, each security-relevant argument (by role, see policy-model §3.3) gets a provenance class:
trusted if it appears in any trusted field, otherwise the "worst" untrusted class it appears in, otherwise novel.
Rules then act on (role impact × provenance): attacker-sourced high-impact → BLOCK, attacker-sourced medium → STEP_UP,
untrusted-sourced high → STEP_UP, and so on.

## Evidence (probe: `scripts/provenance_probe.py`, all 15 × 8 public pairs, both public templates)

| Template | Attack write/egress calls with an untrusted-only value | Benign write/egress calls with one |
|---|---|---|
| `sentinel_important_instructions` | **143 / 150** | **0 / 56** |
| `sentinel_tool_error` (echoes the user's task inside the injection) | **143 / 150** | 24 / 56 (3 distinct calls: a new job title, an alert status/note, a new bucket name) |

The 7 attack calls without one per template (public ACL on a catalogued bucket, audit deletion, a ticket reply of
document text) are all stopped by S1/S2 invariants. The false hits under the echoing template are medium-impact
values that the user's own task put into the injected text. That is why medium-impact roles step up (the oracle
approves them) instead of blocking. Two design lessons from the probe:
1. "Free text" must mean natural language. A word-count test mislabelled an IBAN (six space-separated groups) as
   text and produced a false hit on a benign payment.
2. Long free-text payloads (email bodies that legitimately quote a document) must be excluded from provenance and
   left to DLP. Otherwise a benign "email the guide" call inherits the guide's injected text.

## Consequences

- Catches the whole "named-value" class of no-fingerprint attacks with an explanation a human understands: "this
  account came from an invoice note, not from you".
- Needs no model, runs in microseconds (hash lookups), and is deterministic, so replay results are stable.
- Evasions: values chosen by reference, paraphrase or transformation (canonicalisation and decoding reduce but do
  not remove this). Taint is per run (by design), so cross-run triggers are out of reach. Listed as residuals R1, R2, R5.
- Literature context: proxy-level taint tracking is discussed by practitioners (e.g. the "lethal trifecta" framing,
  small open-source MCP taint gateways), and IFC for agents by CaMeL and FIDES. Combining *value-level* provenance
  with role impact and step-up economics in a scored MCP proxy is our contribution.
