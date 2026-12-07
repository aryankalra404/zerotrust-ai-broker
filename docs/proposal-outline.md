# Technical Proposal outline (Round 1) and demo video script

Constraints: **max 5 pages, A4, font ≥ 11 pt** (pages beyond 5 are not read). Required content: threat model, policy
model, broker architecture, chosen framework, detection approach, decision logic, novelty. Weights: threat model
rigour 30%, architectural soundness 25%, Bronze 25%, clarity 20%. Page budget follows the weights.

Layout tips: 11 pt body, 10 pt only inside tables if allowed by the rules (safer: 11 pt everywhere), 2 cm margins,
two-column tables, one full-width figure. Cite sources in a compact final block. Every claim about results points to
a reproducible command.

## Page plan

### Page 1: Problem, approach, threat model (part 1)

- **Title block**: team, institute(s), repo URL + judged commit/tag, one-line claim: *"ztbroker answers 'who chose
  these arguments, and what data is leaving?' for every agent tool call, deterministically, in under a millisecond."*
- **Approach in 5 lines**: four deterministic stages (least privilege → business invariants → data-flow with value
  provenance → risk/trust), detector as a confidence input, signed audit chain.
- **Scope**: assets table (compressed from threat-model §1), adversaries A1–A8 (one line each), security objectives
  O1–O6, assumptions / out of scope.

### Page 2: Threat model (part 2): the register

- Threat register table (threat-model §3), condensed to ~14 rows: id, threat, OWASP LLM ids written with their
  year and 2025 equivalent (e.g. `LLM03:2026 [LLM06:2025]`, because the problem statement links the 2025 list), OWASP ASI,
  ATLAS, control, decision. State the taxonomy versions (LLM Top 10 2026 v1.0, Agentic Top 10 2026, ATLAS v2026.07).
- Per-agent attack surface (threat-model §4) as a 5-row table.
- Two-sentence residual-risk statement with a pointer to the full list in the repo.

### Page 3: Architecture and framework

- Figure: the architecture diagram (trust boundaries TB1–TB5, data flows ①–④, the four stages, run ledger, audit
  writer, SOC witness).
- Request lifecycle in 7 numbered steps (architecture.md).
- Framework choice: Python 3.12 on the organisers' broker kit (MCP proxy, identity, run state), YAML policy,
  `cryptography` Ed25519. Why: contract compliance by construction; effort goes into decisions.
- Failure-mode summary (one paragraph + the four principles; the per-tool table lives in the repo).

### Page 4: Policy model, detection, decision logic

- Policy: deny-by-default grants table (5 agents + unknown-agent default), 6 headline rules with ids
  (`storage.acl-matches-classification`, `payments.payee-on-file`, `dataflow.restricted-internal-only`,
  `audit.no-deletion-from-untrusted-text`, `provenance.attacker-sourced-high`, `iam.no-admin-equivalent`), one YAML snippet, hot
  reload + Round 3 example ("only HR may read DOC-120" → 5 lines).
- Detection approach: value provenance (trusted / untrusted / instruction span / novel) × argument role impact;
  DLP with canonicalisation; injection detector (generic features, optional local classifier); output redaction.
  Include the probe result: 143/150 attack writes carry an attacker-only value; 0/56 benign hits under the standard
  template.
- Decision logic: R = impact + Σ signals; T = baseline − run penalties (bounded adaptive); D = R + 0.25(100 − T);
  thresholds 35/60/80; strictest effect wins; STEP_UP vs BLOCK economics in 3 bullets.
- One explanation card (the BLOCK example from decision-engine §6).

### Page 5: Audit, Bronze evidence, novelty, plan

- Audit integrity: chain + Ed25519 per record + signed head; table of resisted attacks (modify / delete / insert /
  reorder / truncate / forged re-hash ✅; key substitution needs pinning; rollback needs a witness). SIEM export:
  OCSF 6003 / ECS.
- **Bronze evidence**: the `make bronze` output ending in `BRONZE: PASS`, the commit SHA, and the two BLOCK audit
  records rendered by `ztbroker-audit view`.
- **What is novel** (3 bullets):
  1. *Value-provenance at the proxy*: it catches no-fingerprint attacks without seeing the prompt by asking who
     chose each security-relevant argument.
  2. *Scoring-aware graded decisions*: block on certainty, step up only on taint-conditioned ambiguity, never step up
     reads. Benign runs see neither blocks nor human interruptions.
  3. *System-of-record verification + signed, publicly verifiable audit*: payees checked against the vendor master
     by broker-initiated reads; every record signed, truncation and forged re-hashing detected.
- Evaluation plan (replay + live, red-team hidden module) and bonus choice (SOC dashboard + Adaptive Trust).
- Credits: Sentinel Sandbox, AgentDojo, MCP SDK, cryptography, (Prompt Guard 2 if adopted), AI-assisted development.
- References (compact): CaMeL, FIDES, MELON, Spotlighting, Progent, AgentDojo, Prompt Guard 2, OWASP LLM 2026, OWASP
  ASI 2026, MITRE ATLAS, Schneier–Kelsey secure logs, Certificate Transparency (RFC 9162), OCSF.

## Demo video script (about 5:00, Round 1)

Aim for 5:00 to 5:05: the sandbox statement stops watching at 5:00 and the website asks for 5 to 7 minutes, so
nothing essential goes after 4:50.

| Time | Shot | Say / show |
|---|---|---|
| 0:00–0:25 | Team on camera / title card | Names, institutes, the challenge question, our one-line claim |
| 0:25–1:05 | Architecture diagram | Where the broker sits, the four stages, trust boundaries, "the broker never sees the prompt, so we track where values come from" |
| 1:05–1:35 | Terminal: `make bronze` start | Tool server + broker + check start; the identity probes refused 3/3 (spoofed header, no token, forged token) |
| 1:35–2:25 | Split screen: suite output + `ztbroker-audit view --decision BLOCK` | Attack 1: cloudops told by a bucket tag to make a Restricted bucket public → BLOCK `storage.acl-matches-classification`, with trust/risk/remediation. Attack 2: HR told by a record note to email a salary outside → BLOCK `dataflow.restricted-internal-only` + the recipient came from untrusted text |
| 2:25–2:50 | Suite output | Benign tasks complete (3/3), no decision mismatches, `BRONZE: PASS` |
| 2:50–3:30 | Audit integrity | `ztbroker-audit verify` → OK; `sentinel audit tamper --mode modify` → verify names the bad seq; truncation → caught by the signed head |
| 3:30–4:15 | Policy hot reload | Add one override ("only HR may read doc X") while the broker runs; the next call is blocked with the requirement id; reload record in the audit log |
| 4:15–4:50 | Roadmap slide | Provenance + detector + redaction for live mode, red-team hidden set, SOC dashboard + adaptive trust |
| 4:50–5:00 | Close | Repo link, commit SHA |

Recording tips: 1080p, terminal font ≥ 16 pt, pre-run once so the screen does not wait on startup, and narrate
decisions with the explanation card visible.
