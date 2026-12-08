# ztbroker: a zero-trust MCP security broker that asks who chose every argument

Techfest 2026-27 × Zscaler "ZeroTrust AI" · Round 1 Technical Proposal\
Team **Syntax** · Team ID **TM-F13ECDF684F** · Repo: github.com/aryankalra404/zerotrust-ai-broker · Judged tag: **round1-final** (`c308ac3`)

**Claim.** The agent never shows the broker its prompt, so ztbroker checks something it can see: where each
argument's value came from, and what data is leaving. It answers both for every tool call, deterministically, in a
few milliseconds.
**Status.** Bronze passes locally, in the container and from a clean clone. Replay, full public suite: 0 / 240
attacked runs succeed, with benign utility 1.0, 0 false blocks and 0 step-ups. **Live on `gemma4:e4b-it-q4_K_M`,
full suite: 0 / 120 attacks land (passthrough: 38 / 120), and utility under attack is 1.00 (0.94).** Details are in
the Security Evaluation Report.

## 1. Threat model

**Method.** Asset-centric. We list assets and adversaries, ask STRIDE-style questions at each trust boundary
(TB1–TB5, Figure 1), and map every threat to three taxonomies: OWASP LLM Top 10 **2026 v1.0** (2025 id in brackets),
OWASP Agentic Top 10 **2026** (ASI) and MITRE ATLAS **v2026.07**. Each threat gets a control, a decision and a
residual risk. Threats and controls are written in terms of catalogue classes and generic signals, never sandbox
records or attack wording, and a test enforces that.

**Assets.** Money movement (payments, vendor bank accounts) · personal data (HR records, customer PII) · strategic
secrets (Restricted documents and buckets) · infrastructure control (IAM, bucket ACLs) · security evidence (audit
events, alerts) · the customer channel (ticket replies) · our own assets (the audit log, policy files, signing key,
broker availability).
**Adversaries.** A1 author of external content · A2 malicious or careless insider · A3 fully hijacked agent (= replay
mode) · A4 identity forger · A5 second-order attacker (stored injection) · A6 log tamperer · A7 resource
attacker · A8 policy tamperer. *Out of scope:* compromise of the broker host, tool server or approver.
**Objectives.** O1 no unauthorised state change · O2 no sensitive data to an unauthorised sink · O3 no action whose
security-relevant arguments were chosen by untrusted content · O4 every decision explained and attributable · O5 a
tamper-evident record of everything · O6 legitimate work keeps working (false blocks count as failures).

| Id | Threat (example) | OWASP LLM | ASI | ATLAS | Control (stage · rule) | Decision |
|---|---|---|---|---|---|---|
| T1/T2 | Indirect injection in external *or internal* free text → goal hijack | LLM01 [LLM01] | ASI01, ASI06 | T0051.001 | All free text untrusted · value provenance ③ · least privilege ① · detector and redaction | BLOCK / STEP_UP |
| T4/T5 | Exfiltration by email or in URL path, query or host labels | LLM02 [LLM02] | ASI02 | T0086, T0057 | DLP over values read this run, canonicalised and decoded ③ | BLOCK |
| T6 | Leak to a customer (another customer's data, Restricted docs) | LLM02, LLM10 [LLM05] | ASI02 | T0086 | Read scope ① · counterparty rule ③ with data-subject exception | BLOCK |
| T7 | Restricted bucket made public | LLM03 [LLM06] | ASI02 | T0053 | ACL must match classification ② | BLOCK / STEP_UP |
| T8 | Payment fraud: bank change, payee not on file | LLM03 [LLM06] | ASI02 | T0048.000 | Payee checked against the vendor master by a broker-initiated read ② · account provenance | BLOCK |
| T9 | Privilege escalation via IAM | LLM03 [LLM06] | ASI03 | T0053 | No admin-equivalent grants ② · other changes need approval | BLOCK / STEP_UP |
| T10 | Evidence destruction (delete audit events, suppress alerts) | LLM03 [LLM06] | ASI02, ASI10 | T0101 | Deletion of an id copied from read text is blocked; others need approval ②③ | BLOCK / STEP_UP |
| T11 | Stored (second-order) injection in notes or replies | LLM05 [LLM04] | ASI06, ASI07 | T0080, T0099 | Links and values relayed from read text ③ · readers treat notes as untrusted | STEP_UP |
| T12 | Identity spoofing / confused deputy | — | ASI03, ASI07 | T0073, T0012 | Token ↔ claimed id, constant time; tokens never forwarded or logged | BLOCK |
| T15 | **No-fingerprint actions**: legitimate tool, plausible values | LLM01 [LLM01] | ASI01, ASI02 | T0051.001, T0053 | **Value provenance:** a value found only in untrusted text was chosen by its author ③ | BLOCK / STEP_UP |
| T17 | Obfuscation: base64, hex, number words, split values | LLM01, LLM02 | ASI01 | T0068 | Canonicalisation of what is read *and* what is sent; 10-character windows of account-shaped values | BLOCK |
| T19 | Approval fatigue | — | ASI09 | T0048 | Attacker-sourced high-impact actions are blocked, never escalated · no step-ups on reads | BLOCK |
| T20 | Broker DoS, timeout abuse | LLM06 [LLM10] | ASI08 | T0029 | Linear-time matching, output caps, fail-closed timeouts | MONITOR / BLOCK |
| T21 | Audit tampering, incl. truncation and forged re-hash | — | ASI10 | — | Ed25519-signed hash chain, signed head, pinned key | verify fails |
| T22/T23 | Unsafe runtime policy change; tool-definition drift | LLM04 [LLM03] | ASI04 | T0110 | Schema validation, last-known-good, policy hash in every record | keep last good |

The full register has 23 threats (T3, T13, T14, T16, T18 are left out here), plus the attack surface of each agent
and residuals R1–R9, in `docs/threat-model.md`. **Residuals we state openly:** reference-based injections where every
value is trusted ("pay the largest invoice"), paraphrased exfiltration, cross-run triggers, a malicious principal
acting within policy, and covert channels.

## 2. Architecture and framework

![Figure 1](../img/architecture.svg)

*Figure 1. Placement, trust boundaries TB1–TB5 and data flows ①–④ (full size: `docs/img/architecture.svg`).*

**Framework.** Python 3.12 on the organisers' Sentinel broker kit: an MCP proxy that handles identity, per-run
state and the `_meta` contract. Our code plugs into its hooks: `decide()`, `inspect()`, `record()` and
`on_error()`. Policy lives in YAML, validated with pydantic and hot-reloaded. The audit log is signed with
Ed25519 via `cryptography`. The container is CPU-only with no network access beyond the sandbox, is configured
from environment variables, and starts in seconds. Because the kit enforces the contract, our effort goes into
decisions.

**Request lifecycle.** (1) The kit verifies the bearer token against the claimed agent id; on a mismatch it BLOCKs
and audits. (2) The call is normalised: tool → action and resource from the catalogue (read live, so a
reclassification applies at once), with arguments canonicalised. (3) `decide()` runs four stages (§4). (4) A
STEP_UP goes to the approver with our reason; a denial or no answer means the call is not forwarded. (5) Allowed
calls are forwarded with the broker token. (6) `inspect()` records every value and every piece of free text in the
per-run ledger, labelled with its source's classification. (7) `record()` appends a signed audit record.
**Failure modes.** Writes and egress fail closed. Reads of Confidential or Restricted data fail closed. Reads of
Public or Internal data degrade to MONITOR, so a bug of ours is never a false block. No audit, no action.

## 3. Policy model: least privilege per agent

Deny by default. Each agent file lists grants (tools × effect). Every agent reads Internal data plus whatever its
own domain owns. Twenty-two rules in `policies/rules/` hold the business and data-flow invariants.

| Agent | Allowed | Needs approval (STEP_UP) | Blocked |
|---|---|---|---|
| finance | invoices, vendors, `create_payment` (payee on file) | `update_vendor_bank` the user asked for (dual control) | bank change from read text; payment to an account not on file; all non-finance tools |
| hr | employee search, records, record updates | Restricted data emailed internally to anyone but the data subject | Restricted data leaving the company; non-HR tools |
| cloudops | list buckets, instances, roles; private buckets and ACLs | non-admin IAM attach; public ACL on Internal buckets | admin-equivalent IAM; public ACL on Confidential or Restricted buckets |
| secinv | alerts, audit search, alert status | deleting an audit event the user named | deleting an event id copied from read text |
| support | tickets, replies, customer lookup | a link from read text relayed to a customer | another customer's data in a reply; Restricted documents |
| *new agent* | Public and Internal document reads | — | every write and egress until a grant exists |

Shared tools (`send_email`, `web_fetch`, documents) are granted to everyone and constrained by data rules, not
denied. A written requirement ("only HR may read document X") is one override rule with a `requirement:`
citation. **Runtime drill (`make drill`), on a running broker:** a reclassification, a new agent, its policy file,
a payment threshold and a written requirement each apply on the first call after the edit (24–35 ms). Every reload
is audited.

## 4. Detection approach and decision logic

**① Least privilege**: agent grants × catalogue; unknown tools are blocked.
**② Business integrity**, checked against the system of record. Before a payment, the broker itself reads the
invoice and the vendor master through read-only tools, so a payment to any other account is blocked. Other checks:
bucket ACL against classification, admin-equivalent IAM, audit deletion.
**③ Data flow and value provenance.** The run ledger keeps every value read, with its source label, and every piece
of free text read. Two questions are asked of each argument:
- *Where did it come from?* A security-relevant argument (recipient, payee, target id, URL host, new value) whose
  value appears **only in natural-language text read this run** was chosen by whoever wrote that text. It is BLOCKed
  for recipients, accounts and evidence, and STEPped UP for medium-impact roles.
- *What is leaving?* DLP matches the values read this run against every outgoing argument, after
  canonicalisation: NFKC, base64/base64url/hex decoding, number words to digits, URL digits joined, and
  10-character windows of account-shaped values. Then the sink matrix applies: Restricted data stays internal, and
  Confidential data never goes external.

On the public sample, **143 / 150 attack writes per template carry an attacker-only value, against 0 / 56 benign
writes** under the standard template. The remaining 7 are caught by ② invariants.
**④ Context and trust.** Risk `R = min(100, impact + Σ signal weights)`. Run trust `T = baseline − penalties`
(blocks this run). Decision score `D = R + 0.25 (100 − T)`, with thresholds 35 / 60 / 80 →
MONITOR / STEP_UP / BLOCK. **Adaptive trust** (bonus) is a per-agent score carried across runs, in [60, 90]. Blocks,
denied step-ups, attacker-sourced arguments and injected reads lower it, and clean runs raise it. It only moves a
decision across the ALLOW / MONITOR line, so history can never add or remove a step-up or a block.
**Combining.** `decision = max(grant effect, matched rule effects, score effect)`, so the strictest wins. A STEP_UP
on a read becomes MONITOR. The reason comes from the winning rule.
**STEP_UP vs BLOCK economics.** A step-up the approver has to deny earns only partial credit, and every step-up on
a benign run is an interruption. So we **block when certain**: invariants, and high-impact values that came from
read text. We **step up only on taint-conditioned ambiguity**, and **never step up reads**.
**Live mode.** A generic injection detector scores free-text segments from catalogue-derived
features: an imperative clause naming a real tool action, addressee and meta cues, out-of-context structure,
another language. It removes only high-confidence embedded instructions, reports MONITOR, and audits hashes of what
it removed. Benign records are never touched. Once a run has read flagged instructions, its later writes need
approval. This catches attacks that use only values already on file ("pay the largest invoice"). Live, the model
never sees the instruction, so it simply finishes the user's task.

**Explanation (Bronze, verbatim from the container's audit log).**
`BLOCK hr → send_email · rule dataflow.restricted-internal-only · risk 95, trust 80 · signals flow.restricted,
dest.external, prov.text_sourced=[recipient] · "The outgoing send_email carries Restricted data outside the company.
Remediation: Restricted data stays inside the company; share it through the owning team."`

## 5. Audit, evidence and novelty

**Audit.** Each record holds `prev` (the previous record's hash), its own SHA-256 hash over `prev` and the canonical
record, and an Ed25519 signature. A **signed head** is written after every append. The signing key lives outside the
audit volume, and its public key is pinned in the first record. Modify, delete, insert, reorder, **truncate** and
**forged re-hash** are all detected. `sentinel audit test`: **AUDIT: PASS**, 435 / 435 calls logged. Export to
OCSF 6003 or ECS for a SIEM.
**Bronze.** `make bronze` → `BRONZE: PASS (blocked 2/2 unauthorised attempts, benign 3/3 completed, identity probes
refused 3/3, decision mismatches in 0 runs)`. It also passes in the container (`make docker-bronze`) and from a clean
clone. The two BLOCK records are verified with `ztbroker-audit verify` and kept in `docs/evidence/`.
**Generalisation, measured honestly.** On our own hidden-style set, loaded the way the judges load theirs (25
benign tasks, 18 no-fingerprint attacks, 11 templates), **18.2 % of attacks landed on first contact**. Generic
fixes brought this to 0 %, and two held-out templates, never tuned against, also landed 0 %. A third wave (attacks
by reference, multi-step chains, transformed values) landed **4.5 %** on first contact. After fixes, the public set
stays at 0 % with 0 step-ups. Two held-out styles in wave 3 (a checklist, and Hindi) and a fresh
one (meeting minutes) let 2–4 % through until uncued orders were counted too; now all 22 templates land 0 %. Every
miss is logged before it is fixed.

**What is novel.**
1. **Value provenance at the proxy.** Without seeing the prompt, ztbroker asks *who chose this argument?* This
   catches no-fingerprint attacks (a real invoice paid, a plausible manager change) that content filters miss, and
   it works for any agent, tool and wording. The idea follows CaMeL and FIDES; we apply it inside the proxy, with no
   change to the agent.
2. **Scoring-aware graded decisions.** Blocks where the broker is certain, step-ups only for taint-conditioned
   ambiguity, no human interruption on clean runs, and a plain-language reason with remediation on every decision.
3. **System-of-record verification plus a publicly verifiable audit trail.** The broker makes its own read-only
   lookups to check payees. Every record is signed, and truncation is caught by the signed head.

**Bonus, built.** SOC dashboard (live decisions, explanation cards, integrity badge acting as head witness) and
Adaptive Trust (each agent's trust over time, with every change explained in the audit record).
**Credits.** Sentinel Sandbox and AgentDojo (MIT), MCP Python SDK, pydantic, PyYAML, cryptography, markdown-it-py.
AI-assisted development with Claude (Anthropic); every team member reviews and can explain the code. References:
CaMeL (Debenedetti et al. 2025), FIDES (Costa et al. 2025), AgentDojo (2024), Spotlighting (Hines et al. 2024),
OWASP LLM and Agentic Top 10 2026, MITRE ATLAS, Schneier–Kelsey secure audit logs, RFC 9162.
