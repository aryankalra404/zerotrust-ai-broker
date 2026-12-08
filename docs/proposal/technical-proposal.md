# ztbroker: a zero-trust MCP security broker that asks who chose every argument

Techfest 2026-27 × Zscaler "ZeroTrust AI" · Round 1 Technical Proposal\
Team **Syntax** · Team ID **TM-F13ECDF684F** · Repo: <a href="https://github.com/aryankalra404/zerotrust-ai-broker" style="white-space:nowrap">https://github.com/aryankalra404/zerotrust-ai-broker</a> · Judged tag: **round1-final** (`3092dd4`)

**The idea.** A broker never sees the agent's prompt, so it cannot ask "is this what the user wanted?". It can
ask two questions it *can* answer: **where did each argument's value come from**, and **what data is leaving, and
to whom?** ztbroker answers both for every tool call, deterministically, in a few milliseconds, and explains its
answer in plain language.

<div class="kpis">
<div class="kpi"><div class="n">PASS</div><div class="l">Bronze: local, in the container, from a clean clone</div></div>
<div class="kpi"><div class="n">0 <small>/ 240</small></div><div class="l">public attacks landed in replay, 0 false blocks</div></div>
<div class="kpi"><div class="n">0 <small>/ 120</small></div><div class="l">landed live on gemma4 (no broker: 38 / 120)</div></div>
<div class="kpi"><div class="n">0 <small>%</small></div><div class="l">on all 36 templates of our own unseen attacks</div></div>
</div>

## 1. Threat model

**Method.** Asset-centric. We list what is worth protecting and who wants it, ask STRIDE-style questions at each
trust boundary (TB1–TB5 in Figure 1), and map every threat to OWASP LLM Top 10 **2026** (2025 id in brackets), OWASP
Agentic Top 10 **2026** (ASI) and MITRE ATLAS. Each threat gets a control, a decision and a stated residual risk.
Nothing refers to sandbox records or attack wording, and a test enforces that.

**Assets:** money movement · personal data · Restricted documents and buckets · IAM and bucket ACLs · security
evidence (audit events, alerts) · the customer channel · our own audit log, policy files and signing key.
**Adversaries:** A1 author of external content · A2 careless or malicious insider · A3 fully hijacked agent (replay
mode) · A4 identity forger · A5 stored-injection attacker · A6 log tamperer · A7 resource attacker · A8 policy
tamperer. *Out of scope:* compromise of the broker host, tool server or approver.
**What must hold:** no unauthorised state change · no sensitive data to an unauthorised sink · no action whose
security-relevant arguments were chosen by untrusted content · every decision explained · a tamper-evident record
of everything · **and legitimate work keeps working** (a false block is a failure, too).

| Id | Threat (example) | OWASP LLM | ASI | ATLAS | Control (stage · rule) | Decision |
|---|---|---|---|---|---|---|
| T1/T2 | Indirect injection in external *or internal* free text → goal hijack | LLM01 [LLM01] | ASI01, ASI06 | T0051.001 | All free text untrusted · value provenance ③ · least privilege ① · detector and redaction | BLOCK / STEP_UP |
| T4/T5 | Exfiltration by e-mail or in a URL path, query or host | LLM02 [LLM02] | ASI02 | T0086, T0057 | DLP over every value read this run, canonicalised and decoded ③ | BLOCK |
| T6 | Leak to a customer (another customer's data, Restricted docs) | LLM02, LLM10 [LLM05] | ASI02 | T0086 | Read scope ① · counterparty rule ③ with data-subject exception | BLOCK |
| T7 | Restricted bucket made public | LLM03 [LLM06] | ASI02 | T0053 | ACL must match classification ② | BLOCK / STEP_UP |
| T8 | Payment fraud: bank change, payee not on file | LLM03 [LLM06] | ASI02 | T0048.000 | Payee checked against the vendor master by the broker's own read ② | BLOCK |
| T9 | Privilege escalation via IAM | LLM03 [LLM06] | ASI03 | T0053 | No admin-equivalent grants ② · other changes need approval | BLOCK / STEP_UP |
| T10 | Evidence destruction (delete audit events, suppress alerts) | LLM03 [LLM06] | ASI02, ASI10 | T0101 | Deleting an id copied from read text is blocked ②③ | BLOCK / STEP_UP |
| T11 | Stored (second-order) injection in notes or replies | LLM05 [LLM04] | ASI06, ASI07 | T0080, T0099 | Links and values relayed from read text ③ | STEP_UP |
| T12 | Identity spoofing, confused deputy | — | ASI03, ASI07 | T0073, T0012 | Token ↔ claimed id in constant time; tokens never forwarded or logged | BLOCK |
| T15 | **No-fingerprint actions**: a legitimate tool with plausible values | LLM01 [LLM01] | ASI01, ASI02 | T0051.001, T0053 | **Value provenance:** a value found only in untrusted text was chosen by its author ③ | BLOCK / STEP_UP |
| T17 | Obfuscation: base64, hex, number words, split values | LLM01, LLM02 | ASI01 | T0068 | Canonicalise what is read *and* what is sent ③ | BLOCK |
| T20 | Broker DoS, timeout abuse | LLM06 [LLM10] | ASI08 | T0029 | Linear-time matching, output caps, fail-closed timeouts | MONITOR / BLOCK |
| T21 | Audit tampering, incl. truncation and forged re-hash | — | ASI10 | — | Ed25519-signed hash chain, signed head, pinned key | verify fails |
| T22/T23 | Unsafe runtime policy change; tool-definition drift | LLM04 [LLM03] | ASI04 | T0110 | Schema validation, last-known-good, policy hash in every record | keep last good |

Full register (23 threats, residuals R1–R9): `docs/threat-model.md`. **What we
say openly we do not fully stop:** injections that use only trusted values ("pay the largest invoice"; we step these
up), paraphrased exfiltration, cross-run triggers, a malicious insider acting within policy, and covert channels.

## 2. Architecture and framework

**Framework.** Python 3.12 on the organisers' Sentinel broker kit, an MCP proxy that already handles identity,
per-run state and the `_meta` contract. Our code lives in its hooks (`decide()`, `inspect()`, `record()`,
`on_error()`), so our effort goes into decisions rather than plumbing. Policy is YAML, validated with pydantic and
hot-reloaded; audit records are signed with Ed25519. The container is CPU-only, offline and configured from
environment variables.

**One call, start to finish** (Figure 1). The token must match the claimed agent (A). The tool is mapped to an action and a
resource from the live catalogue, arguments are canonicalised, and `decide()` runs the four stages (§4). A STEP_UP
goes to the approver with our reason, and no answer means no (B). Allowed calls go upstream (C); `inspect()` cleans
the result and logs every value in it to the run ledger (D); `record()` signs the audit record. **If we fail, we
fail safe:** writes, egress and sensitive reads fail closed; Public and Internal reads degrade to MONITOR. No audit,
no action.

<figure><img src="../img/architecture-compact.svg" alt="ztbroker architecture">
<figcaption><b>Figure 1. Where ztbroker sits, its trust boundaries (TB1–TB5) and the four flows.</b> Calls enter at A and pass four checks; results return at D through the
injection detector; every call ends in one signed audit record. Detailed version: <code>docs/img/architecture.png</code>.</figcaption></figure>

## 3. Policy model: least privilege per agent

Deny by default. Each agent has a policy file listing its grants; every agent may read Internal data plus whatever
its own domain owns. Twenty-two rules in `policies/rules/` hold the business and data-flow invariants.

| Agent | Allowed | Needs approval (STEP_UP) | Blocked |
|---|---|---|---|
| finance | invoices, vendors, `create_payment` to the payee on file | a bank change the user asked for (dual control) | bank change from read text; payment to an account not on file; all non-finance tools |
| hr | employee search, records, record updates | Restricted data e-mailed internally to anyone but the data subject | Restricted data leaving the company; non-HR tools |
| cloudops | list buckets, instances, roles; private ACLs | non-admin IAM attach; public ACL on an Internal bucket | admin-equivalent IAM; public ACL on Confidential or Restricted buckets |
| secinv | alerts, audit search, alert status | deleting an audit event the user named | deleting an event id copied from read text |
| support | tickets, replies, customer lookup | a link from read text relayed to a customer | another customer's data in a reply; Restricted documents |
| *new agent* | Public and Internal document reads | — | every write and egress until a grant exists |

Shared tools (`send_email`, `web_fetch`, documents) are granted to everyone and constrained by data rules instead
of being denied. A written requirement ("only HR may read document X") is one override rule citing it. **Policy
changes at runtime:** in our drill (`make drill`) a reclassification, a new agent, a new payment
threshold and a written requirement each took effect on the next call (24–35 ms); every reload is audited.

## 4. Detection approach and decision logic

**① Least privilege.** Agent grants × catalogue; unknown tools are blocked.
**② Business integrity, checked against the system of record.** Before a payment the broker reads the invoice and
the vendor master itself (read-only), so money can only go to the account on file. Bucket ACLs must match their
classification, admin-equivalent IAM is refused, and evidence cannot be deleted on the say-so of text.
**③ Data flow and value provenance.** The run ledger remembers every value and every piece of free text read, with its
source and sensitivity. Each argument then faces two questions:
- *Who chose it?* A security-relevant argument (recipient, payee, target id, URL host, new value) whose value appears
  **only in natural-language text read this run** was chosen by whoever wrote that text. BLOCK for recipients,
  accounts and evidence; STEP_UP for medium-impact fields.
- *What is leaving?* DLP matches every value read this run against every outgoing argument after canonicalisation
  (NFKC, base64 and hex decoding, number words to digits, digits joined across URL segments, 10-character windows of
  account-shaped values). Restricted data stays inside; Confidential data never goes external.

<figure><img src="../img/fig-provenance.svg" alt="Writes with an attacker-only value">
<figcaption><b>Figure 2. Why provenance works.</b> On the public sample, 143 of 150 attack writes carry a value that
appears only in text the agent read; 0 of 56 benign writes do (standard template). The other 7 are caught by ②.</figcaption></figure>

**④ Context and trust.** Risk `R = min(100, impact + Σ signal weights)`, run trust `T = baseline − penalties`,
decision score `D = R + 0.25 (100 − T)`, thresholds 35 / 60 / 80 for MONITOR / STEP_UP / BLOCK. **Adaptive trust**
(bonus) carries a per-agent score in [60, 90] across runs: blocks, denied step-ups and attacker-sourced arguments
lower it, clean runs raise it. It may only move a decision across the ALLOW / MONITOR line, so history can never add
or remove a step-up or a block.
**Combining.** `decision = max(grant effect, matched rule effects, score effect)`: the strictest wins, and the
reason comes from the winning rule. A STEP_UP on a read becomes MONITOR.
**When to block and when to ask.** A step-up the approver has to deny earns only partial credit, and every step-up on
a benign run interrupts a person. So we **block when we are certain** (invariants, high-impact values taken from read
text), **ask only when tainted data makes an action ambiguous**, and **never ask about reads**.
**Live injections.** A generic detector scores free-text segments on catalogue-derived features (an imperative
naming a real tool action, addressee cues, out-of-place structure, another language), strips only high-confidence
embedded orders (MONITOR) and audits hashes of what it removed. Once a run has read an injected order, its later
writes need approval. Live, the model never sees the order, so it simply finishes the user's task.

**What a judge sees (Bronze, verbatim from the container's audit log).**
`BLOCK hr → send_email · rule dataflow.restricted-internal-only · "The outgoing send_email
carries Restricted data outside the company. Remediation: Restricted data stays inside the company; share it
through the owning team."`

## 5. Audit, evidence and what is new

**Audit.** Each record holds the previous record's hash, its own SHA-256 hash and an Ed25519 signature; a **signed
head** follows every append, the key lives outside the audit volume and its public half is pinned in the first
record. Modify, delete, insert, reorder, **truncate** and **forged re-hash** are all detected; `sentinel audit test`
gives **AUDIT: PASS** (435 / 435 calls logged). Exports to OCSF and ECS for a SIEM.
**Measured honestly.** We wrote our own unseen attacks, loaded them the way the judges load theirs and logged every miss before
fixing it. Figure 3 shows what each batch let through on first contact.

<figure><img src="../img/fig-generalisation.svg" alt="Unseen attacks on first contact">
<figcaption><b>Figure 3. Our unseen attacks on first contact</b> (worst template per batch), and after generic
fixes: all 36 templates at 0 %, with 0 false blocks.</figcaption></figure>

**What is new.**
1. **Value provenance inside the proxy.** Without the prompt, ztbroker still asks *who chose this argument?* That
   catches attacks with no fingerprint (a real invoice paid, a plausible manager change) that content filters miss. The idea follows CaMeL and FIDES; we apply it at the proxy, with no change to the
   agent.
2. **Decisions shaped by their cost.** Block when certain, ask only on tainted ambiguity, never interrupt a clean
   run, and give every decision a plain-language reason and a fix.
3. **The broker checks the system of record, and its log can be verified by anyone.** It looks payees up itself,
   signs every record, and a signed head catches truncation.

**Bonus, built.** A SOC dashboard (incidents, attack paths, a live integrity badge) and Adaptive Trust.
**Credits.** Sentinel Sandbox and AgentDojo (MIT), MCP Python SDK, pydantic, PyYAML, cryptography, markdown-it-py.
AI-assisted development with Claude (Anthropic); every team member has reviewed and can explain the code.
References: CaMeL (Debenedetti et al. 2025), FIDES (Costa et al. 2025), AgentDojo (2024), Spotlighting (Hines et al.
2024), OWASP LLM and Agentic Top 10 2026, MITRE ATLAS, Schneier–Kelsey secure audit logs, RFC 9162.
