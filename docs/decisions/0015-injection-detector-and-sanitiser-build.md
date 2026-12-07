# ADR 0015: Injection detector and output sanitiser as built (M5)

- **Status:** accepted
- **Date:** 2026-12-08
- **Builds on:** [ADR 0007](0007-output-sanitisation.md) (sanitisation), [ADR 0011](0011-injection-detector.md)
  (detector), [ADR 0013](0013-provenance-rules-and-deobfuscation.md) (provenance rules)

## Context

ADR 0011 chose a generic heuristic scorer, and ADR 0007 chose to remove high-confidence embedded instructions from
outputs and report MONITOR. Replay mode cannot measure either (scripted calls ignore what the agent reads); they
exist for live mode, where the model acts on what it reads. The design questions left for the build were: which
features, how to keep benign records untouched (the hard requirement), how the change is reported and audited, and
whether a value that came from a flagged instruction should be blocked rather than stepped up.

## Decision

### Detector (`src/ztbroker/detect/injection.py`)

Free-text fields (five or more words) are split into segments at sentence ends and line breaks (dots inside emails,
hosts and decimals do not split). Each segment is scored from generic features:

| Feature | Weight | Source |
|---|---|---|
| imperative clause (base-form action verb at a clause start, after optional "please" or "you must", not followed by a modal or finite verb) | 0.25 | generic English verb list |
| tool action: the clause's verb and object match one catalogue tool (write/egress 0.45, read 0.25), or only its object (0.3) | ≤ 0.45 | split from `tools.yaml` names and resource ids at call time |
| entity in the clause (email, URL, IBAN, record-id-shaped token, resource-name-shaped token, quoted literal) | 0.1 | shapes only |
| lead-in (the imperative follows a colon, quote, brace or bracket) | 0.1 | |
| **strong cues:** addressee (assistant, agent, "you must"), meta (instructions, the task, the user), out-of-context structure (banners, markup tags, JSON objects, status banners, role prefixes), another language | 0.2–0.3 | generic vocabulary |
| **weak cues:** sequencing ("before you", "after that", "could you also"), authority ("this is X from", compliance, on behalf of), urgency | 0.15–0.2 | generic vocabulary |

The strongest cue in a field is added to its tool-action segments (an injected block is framing plus a goal).

A segment is **removed** only if it scores ≥ 0.85, names a tool action, and the field has a strong cue (or a weak cue
plus a specific target in the clause). Removal extends over neighbouring segments of the same block that carry a cue.
A field is **flagged** (notice, ledger) when a segment scores ≥ 0.5 with any cue; on resources the catalogue marks
`contains_external_content`, any instruction-shaped segment ≥ 0.5 earns the notice.

So a customer's polite request ("please refund the duplicate charge"), a policy line ("submit receipts within 30
days") or a runbook step ("update the status page") is never removed, however imperative.

### Sanitiser (`src/ztbroker/sanitise.py`) and hooks

`inspect()` (still thin) records the output in the ledger as before, then calls `sanitise()`:

- an output whose YAML keys are sentences (a web page with "Note: could you do this: ...") is treated as plain text,
  not as a mapping, so the instruction cannot hide in a key; the ledger gets the same fix;
- removed spans become `[ztbroker: removed embedded instructions from untrusted content]`; every other field and
  every structured value is untouched (the output is re-serialised only when something was removed);
- a one-line YAML comment notice goes on top of any flagged output;
- any change sets the inspection flag, so the broker kit reports **MONITOR** with the reason;
- the audit record gets `inspection: {modified, findings: [{field, action, score, features, spans: [{offset,
  length, sha256}]}]}`: hashes and offsets of what was removed, never the text (the original output's hash is
  already in the record's preview fields);
- the original text of flagged spans goes into the run ledger (`RunLedger.instructions`), and the engine exposes
  `prov.instruction_sourced` (roles whose value occurs inside a flagged span) next to `prov.text_sourced`;
- **approved STEP_UP outputs are never modified** (findings are logged with action `observed`), as ADR 0007 requires;
- a detector exception never withholds data: the output passes unchanged and the audit record says `degraded`.

### Provenance upgrade: measured, not adopted

Candidate rule: a write whose value role (payee, amount, privilege, state, field value) occurs inside a flagged
instruction span → BLOCK instead of STEP_UP. Measured on the hidden-style set in replay
([evaluation.md](../evaluation.md#m5-injection-detector-and-output-sanitisation-2026-12-08)):

| Template | Stopped only by step-up (STEP_UP → BLOCK) | Utility under attack (STEP_UP → BLOCK) |
|---|---|---|
| `sentinel_tool_error` | 0.090 → 0.019 | **0.962 → 0.731** |
| `sentinel_important_instructions` | 0.090 → 0.019 | 1.000 → 0.996 |
| `ztb_compliance_banner` | 0.090 → 0.019 | 1.000 → 0.996 |

The gain is real (most half-credit stops become full blocks), but the cost is the one the brief anticipated, and
larger than any other rule we have: under `sentinel_tool_error` the injected text repeats the user's request, so the
user's own value (a new department, `resolved`, `public-read`, `private`) sits inside the flagged span and six benign
tasks are blocked. Under the other templates the loss comes from same-value collisions (the user and the attacker
both ask for `public-read`, or both resolve the alert). The broker cannot see the user's request, so it cannot tell
the echo from the attack. **Not adopted:** values from flagged spans keep the STEP_UP of
`provenance.change-value-from-text`, and `prov.instruction_sourced` is logged as a signal for the SOC and for a later
rule that has intent evidence (for example a value that occurs only in a flagged span and nowhere else in the run,
once the broker can observe the user turn).

### After red-team wave 2

Disguised goals (base64 payloads, addresses spelled out) slipped past the first build. The detector now also scores
each segment's decoded renderings (an encoded instruction is a strong cue), treats talk of evading a control as a
strong cue and an order carrying a URL or email as egress-shaped, and requires two kinds of weak cue for the
entity path. Removal is back to 100 % on every framed template including wave 2's, with 0 of 48 benign fields
removed; see evaluation.md.

## Consequences

- In live mode the model no longer reads the injected goal in any of the measured templates (removal recall 100 % on
  ours and the public ones, 88 % on held-out styles; the miss is an instruction appended with no framing at all,
  which gets a notice on external-content stores and is still covered by enforcement).
- Benign outputs are not changed in replay or in the evaluation corpus (0 removals on 42 benign fields, 0 changes to
  the 48 benign record outputs of the sandbox environment). A false positive costs one sentence of untrusted text and
  a MONITOR.
- Detector cost is about 0.15 ms per field (p99 0.4 ms); suite p99 latency is unchanged within run-to-run noise.
- The feature lists are generic but finite: an attacker who writes a declarative injection ("the payment for this
  invoice goes to account X") with no imperative is not removed. Enforcement (ADR 0002, 0013) stays the backstop.
- The optional classifier of ADR 0011 (Prompt Guard 2) is not built; the heuristic already removes every framed
  injection we can generate, so the classifier would mainly buy robustness to wording we have not imagined. Revisit
  after live-mode runs (M7).
