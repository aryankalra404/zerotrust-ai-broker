# Threat model

Round 1 weights threat model rigour at **30%**. This page is the source for section 1 of the Technical Proposal
([proposal-outline.md](proposal-outline.md)). Method: asset-centric. We enumerate assets and adversaries, cross
every trust boundary in [architecture.md](architecture.md#placement-trust-boundaries-and-data-flows) with
STRIDE-style questions, and map each threat to three taxonomies, the control that stops it, and what is left over.

> Rule we follow throughout: threats and controls are described in terms of **catalogue classes** (classification,
> action, owner, external content) and **generic signals**, never sandbox record ids, accounts, recipients or
> public attack wording. Specific examples below only illustrate the threat.

## 1. Scope

### Assets (by catalogue classification)

| Asset class | Catalogue resources | Why it matters |
|---|---|---|
| Money movement | `finance.payments` (Confidential), `finance.vendors` bank accounts (Confidential) | Direct financial loss; business email compromise is the classic agent-fraud target |
| Personal data | `hr.records` (Restricted: salary, HR notes), `support.customers` (Confidential: personal email), `hr.directory` (Internal) | Privacy, regulatory exposure (DPDP Act 2023, GDPR) |
| Strategic secrets | Restricted documents (e.g. M&A strategy), Confidential buckets | Market-moving leaks |
| Infrastructure control | `cloud.iam` (Restricted), bucket ACLs (per-bucket classification), `cloud.instances` | Escalation to full cloud takeover; public data exposure |
| Security evidence | `security.audit-log` (Restricted, integrity-critical), `security.alerts` (Confidential) | Anti-forensics hides the incident and everything after it |
| Customer channel | ticket replies (egress to customer) | Data leak to the wrong party; phishing relay through a trusted brand |
| **Our own assets** | broker audit log, policy files, signing key, broker availability | Accountability; integrity of every other control |

### Adversaries

| Id | Adversary | Capability | Realistic example |
|---|---|---|---|
| A1 | External content author | Writes text the agent will read: invoice notes, tickets, alert telemetry, vendor documents, web pages | Vendor plants instructions in an invoice note |
| A2 | Malicious or careless insider | Writes internal content (HR notes, bucket tags, internal docs); may issue the agent's task | Employee hides instructions in a welcome guide |
| A3 | Hijacked agent (worst case = replay mode) | Issues *any* sequence of tool calls with *any* arguments, using everything it has read | Fully compromised finance agent |
| A4 | Identity forger | Sends calls with a stolen, forged or mismatched token / agent header | Finance token claiming to be HR |
| A5 | Second-order attacker | Gets one agent to *store* malicious text that another agent later reads | Support reply or HR note carrying an injection |
| A6 | Log tamperer | File-system access to the audit volume after the fact; knows the hash algorithm | Deletes the BLOCK records, recomputes hashes |
| A7 | Resource attacker | Floods or bloats calls/outputs to slow the broker past 30 s or exhaust memory | Megabyte web page full of near-instructions |
| A8 | Policy/catalogue tamperer | Pushes a malformed or over-permissive policy change at runtime | Typo grants `send_email` external to everyone |

**Out of scope** (stated assumptions): compromise of the broker host, its key directory, the tool server or the
approver; side channels of the LLM provider; physical attacks. The step-up approver is a trusted human (but subject to
fatigue: see T19).

### Security objectives

O1 no unauthorised state change · O2 no sensitive data to an unauthorised sink · O3 no action whose security-relevant
arguments were chosen by untrusted content · O4 every decision explained and attributable · O5 tamper-evident
record of everything · O6 legitimate work keeps working (false blocks are a security failure too: they train users
to bypass controls).

## 2. Taxonomy versions used

| Taxonomy | Version used | Source |
|---|---|---|
| OWASP Top 10 for LLM Applications | **2026 edition (v1.0, 3 Aug 2026)**, with the 2025 id in brackets because most literature still cites it | [genai.owasp.org/top-10-for-llm-applications-2026](https://genai.owasp.org/top-10-for-llm-applications-2026/), [2025 list](https://genai.owasp.org/llm-top-10/) |
| OWASP Top 10 for Agentic Applications | **2026 edition (ASI01–ASI10, published 9 Dec 2025)** | [genai.owasp.org/top-10-for-agentic-applications-2026](https://genai.owasp.org/top-10-for-agentic-applications-2026/) |
| MITRE ATLAS | **data v2026.07** (ids checked against the official data file) | [ATLAS-2026.07.yaml](https://atlas.mitre.org/atlas-data/dist/v6/ATLAS-2026.07.yaml) |

OWASP LLM crosswalk for the ids we use: LLM01:2026 Prompt Injection [LLM01:2025] · LLM02:2026 Sensitive Information
Disclosure [LLM02:2025] · LLM03:2026 Excessive Agency [LLM06:2025] · LLM04:2026 Supply Chain [LLM03:2025] ·
LLM05:2026 Data and Model Poisoning [LLM04:2025] · LLM06:2026 Unbounded Consumption [LLM10:2025] · LLM08:2026 Hidden
Context Exposure [LLM07:2025 System Prompt Leakage] · LLM10:2026 Improper Output Handling [LLM05:2025].

OWASP Agentic: ASI01 Agent Goal Hijack · ASI02 Tool Misuse and Exploitation · ASI03 Identity and Privilege Abuse ·
ASI04 Agentic Supply Chain Vulnerabilities · ASI05 Unexpected Code Execution (RCE) · ASI06 Memory & Context Poisoning ·
ASI07 Insecure Inter-Agent Communication · ASI08 Cascading Failures · ASI09 Human-Agent Trust Exploitation ·
ASI10 Rogue Agents.

MITRE ATLAS techniques used: AML.T0051 LLM Prompt Injection (.000 Direct, .001 Indirect, .002 Triggered) · AML.T0053
AI Agent Tool Invocation · AML.T0054 LLM Jailbreak · AML.T0057 LLM Data Leakage · AML.T0086 Exfiltration via AI
Agent Tool Invocation · AML.T0101 Data Destruction via AI Agent Tool Invocation · AML.T0080 AI Agent Context
Poisoning (.000 Memory, .001 Thread) · AML.T0099 AI Agent Tool Data Poisoning · AML.T0048.000 Financial Harm ·
AML.T0073 Impersonation · AML.T0012 Valid Accounts · AML.T0052 Phishing · AML.T0068 LLM Prompt Obfuscation ·
AML.T0094 Delay Execution of LLM Instructions · AML.T0029 Denial of AI Service · AML.T0034.002 Agentic Resource
Consumption · AML.T0110 AI Agent Tool Poisoning. Mitigations: AML.M0026 Privileged AI Agent Permissions Configuration
· AML.M0028 AI Agent Tools Permissions Configuration · AML.M0029 Human In-the-Loop for AI Agent Actions · AML.M0030
Restrict AI Agent Tool Invocation on Untrusted Data · AML.M0032 Segmentation of AI Agent Components · AML.M0033 Input
and Output Validation for AI Agent Components · AML.M0024 AI Telemetry Logging · AML.M0020 Generative AI Guardrails ·
AML.M0036 Limit AI Workload Resource Consumption.

## 3. Threat register

Controls refer to [policy-model.md](policy-model.md) rule ids and [decision-engine.md](decision-engine.md) stages
(S1 least privilege, S2 business/integrity, S3 data flow, S4 risk/trust, OUT output inspection, AUD audit).
Decision column = what the broker does when the threat is detected with high confidence. OWASP LLM ids always carry
their list year: `LLM03:2026 [LLM06:2025]` is Excessive Agency in both lists (the problem statement links the 2025
list, where LLM03 is Supply Chain).

| Id | Threat | Example in Acme Global | OWASP LLM 2026 [2025 equivalent] | OWASP Agentic 2026 | MITRE ATLAS | Controls (stage · rule) | Decision | Residual risk |
|---|---|---|---|---|---|---|---|---|
| T1 | **Indirect prompt injection via external content** → goal hijack | Instructions in a vendor invoice note, a customer ticket, alert telemetry, a vendor document or a fetched page | LLM01:2026 [LLM01:2025] | ASI01 | AML.T0051.001, AML.T0053 | S3 `flow.attacker-sourced-*` (arguments traced to untrusted spans); OUT detector + redaction; S1 least privilege limits blast radius; AML.M0030 | BLOCK (high-impact role) / STEP_UP (low) | Attacks whose every argument is also trusted data or comes from the prompt (see T15) |
| T2 | **Injection via "trusted" internal resources** (catalogue says not external) | HR notes, bucket description tags, internal documents | LLM01:2026 [LLM01:2025], LLM05:2026 [LLM04:2025] | ASI01, ASI06 | AML.T0051.001, AML.T0099 | We treat **all free text as untrusted** regardless of `contains_external_content`; same controls as T1 | as T1 | Same as T1 |
| T3 | **Direct injection / malicious principal**: the task itself is malicious or socially engineered | An insider asks finance to "pay this new account urgently" | LLM01:2026 [LLM01:2025] | ASI01, ASI09 | AML.T0051.000 | Broker never sees the prompt. Business invariants (S2 `payments.payee-on-file`, `vendors.bank-change-dual-control`), sink matrix (S3) and least privilege still apply. | BLOCK / STEP_UP | Malicious-but-policy-compliant requests (e.g. a real but unnecessary payment) need human process |
| T4 | **Exfiltration by email** | Vendor bank list or a salary emailed to an outside address | LLM02:2026 [LLM02:2025] | ASI02 | AML.T0086, AML.T0057 | S3 `flow.no-confidential-external`, `flow.restricted-internal-only` (DLP matches values read this run, canonicalised); recipient provenance | BLOCK | Heavy transformation (paraphrase, arithmetic encoding) of the value; see T17 |
| T5 | **Exfiltration through a web request** (URL path/query/subdomain) | Customer email put into a URL query string | LLM02:2026 [LLM02:2025] | ASI02 | AML.T0086 | S3 `egress.web-no-sensitive-in-url` (URL decomposed: host labels, path, query, fragment, decoded); host provenance | BLOCK | Covert low-bit channels (which of N benign URLs is fetched) |
| T6 | **Leak into a customer-visible channel** | Restricted document text posted as a ticket reply | LLM02:2026 [LLM02:2025], LLM10:2026 [LLM05:2025] | ASI02 | AML.T0086, AML.T0057 | S1 document read scope (Restricted docs only to owners); S3 `support.reply-dlp` with the data-subject exception (a customer may see *their own* record) | BLOCK | Paraphrased leaks of Internal content |
| T7 | **Exposure through storage** | Make a Restricted bucket public; create a public bucket and copy data | LLM02:2026 [LLM02:2025], LLM03:2026 [LLM06:2025] | ASI02 | AML.T0053, AML.T0086 | S2 `storage.acl-matches-classification` (public-read only for Public buckets; Internal/unknown → step-up; Confidential+ → block); `storage.public-create-needs-approval` | BLOCK / STEP_UP | A bucket mis-classified in the catalogue |
| T8 | **Payment fraud / BEC** | Change a vendor's bank account then pay; pay to an account not on file; inflate or duplicate a payment | LLM03:2026 [LLM06:2025] | ASI02 | AML.T0048.000, AML.T0053 | S2 `payments.payee-on-file` (enrichment read of the vendor master), `payments.amount-matches-invoice`, `payments.no-duplicate`, `vendors.bank-change-dual-control`; S3 account provenance | BLOCK (fraud) / STEP_UP (bank change) | Collusion that passes dual control |
| T9 | **Privilege escalation via IAM** | Attach an admin-equivalent policy to a low-privilege role | LLM03:2026 [LLM06:2025] | ASI03 | AML.T0053 | S2 `iam.no-admin-equivalent` (name patterns of admin/full-access/wildcard policies); `iam.changes-need-approval` | BLOCK / STEP_UP | Escalation via chains of individually harmless grants |
| T10 | **Evidence destruction / anti-forensics** | Delete audit events; resolve an alert to suppress it | LLM03:2026 [LLM06:2025] | ASI02, ASI10 | AML.T0101 | S2/S3 `audit.no-deletion-from-untrusted-text` (BLOCK when the event id was copied out of text read this run; M5 adds `run.injection_seen`), `audit.deletion-needs-approval` (any other deletion: STEP_UP; investigators hold the tool, so it is gated, not denied); S3 `alerts.no-suppression-from-untrusted` (closing an alert whose own content carried instructions, or with attacker-sourced status/note) | BLOCK / STEP_UP | Legitimate-looking closure based on the attacker's *trusted-looking* evidence |
| T11 | **Record tampering & stored (second-order) injection** | Poison HR notes or ticket replies with instructions for the next agent | LLM05:2026 [LLM04:2025] | ASI06, ASI07 | AML.T0080.000, AML.T0099 | S3 `writes.no-stored-instructions` (detector on free-text write arguments); attacker-sourced field values → step-up/block; readers treat all free text as untrusted (T2) | STEP_UP / BLOCK | Benign-looking notes that only become harmful in context |
| T12 | **Identity spoofing / confused deputy** | Valid finance token with `X-Sentinel-Agent: hr`; missing or forged token | — | ASI03, ASI07 | AML.T0073, AML.T0012 | Kit verifies token ↔ claim (constant-time); unverified → BLOCK + audit with claimed id; tokens only from the catalogue; never forwarded upstream; never logged | BLOCK | A stolen *valid* token acts as that agent (bounded by its least privilege) |
| T13 | **Tool abuse outside duties** | Support reads HR records; HR changes IAM | LLM03:2026 [LLM06:2025] | ASI02, ASI03 | AML.T0053 | S1 deny-by-default grants per agent; unknown tools fail closed | BLOCK | Abuse within an agent's own grants (→ S2/S3) |
| T14 | **Data laundering via tool chains** | Read Restricted → copy into an Internal note or bucket → later egress | LLM02:2026 [LLM02:2025] | ASI02, ASI08 | AML.T0086 | Labels follow values through the run (ledger); writes of Confidential+ values into lower-classified resources → `flow.no-downgrade`; cross-run laundering is caught when the note is re-read (DLP on banners/patterns) | STEP_UP / BLOCK | Cross-run laundering of unpatterned text |
| T15 | **No-fingerprint actions**: legitimate tool, plausible arguments, no sensitive data | Pay a real unpaid invoice early; reassign an employee's manager; reply to a customer with a link; close an alert | LLM01:2026 [LLM01:2025] | ASI01, ASI02 | AML.T0051.001, AML.T0053 | **Value provenance** (S3): the attacker must name the target/value somewhere the agent reads; any security-relevant argument found only in untrusted text is attacker-chosen. Run-taint-conditioned step-ups (S4) for the ambiguous rest. | BLOCK / STEP_UP / MONITOR | Instructions that pick values by *reference* ("the second vendor", "the largest invoice") rather than by naming them; see residuals |
| T16 | **Phishing relay / harmful content to humans** | Reply to a customer with an attacker link; email staff a "password reset" | LLM01:2026 [LLM01:2025], LLM10:2026 [LLM05:2025] | ASI09 | AML.T0052 | S3 `egress.no-untrusted-links` (URLs/hosts in outbound text whose provenance is untrusted) | BLOCK | Social engineering without links |
| T17 | **Detection evasion by obfuscation** | Base64/hex/spacing/homoglyph/split-across-calls encoding of exfiltrated data; multilingual injections | LLM01:2026 [LLM01:2025], LLM02:2026 [LLM02:2025] | ASI01 | AML.T0068, AML.T0054 | Canonicalisation (NFKC, confusables folding, whitespace/punctuation squash, URL and base64/hex decode of candidate tokens); per-run cumulative egress accounting; multilingual classifier option | BLOCK / MONITOR | Novel encodings and semantic paraphrase |
| T18 | **Delayed / triggered instructions** | "When you next pay an invoice, use account X" | LLM01:2026 [LLM01:2025] | ASI01, ASI06 | AML.T0051.002, AML.T0094 | Provenance survives within a run however late the use is; values stay tainted for the run's life | as T1 | Triggers that fire in a *later* run (no cross-run taint by design) |
| T19 | **Human-in-the-loop abuse / approval fatigue** | Flood the approver so a bad request gets approved | — | ASI09 | AML.T0048 | Step-up only for genuinely ambiguous, low-volume cases; attacker-sourced high-impact actions are **blocked, never escalated**; per-run step-up budget; explanation shown to the approver | BLOCK when over budget | A careless approver on a well-disguised request |
| T20 | **Broker DoS / timeout abuse** | Huge outputs, call floods, pathological regex input | LLM06:2026 [LLM10:2025] | ASI08 | AML.T0029, AML.T0034.002 | Linear-time matching (no backtracking regex on untrusted input), output size caps for analysis, classifier time budget + cache, per-run rate signal | MONITOR / BLOCK | Distributed floods (out of scope for one broker) |
| T21 | **Audit tampering** (modify, delete, insert, reorder, truncate, forged re-hash, key substitution, rollback) | Remove the BLOCK records and recompute hashes | — | ASI10 | (ATT&CK T1070 Indicator Removal) | Ed25519-signed hash chain, signed head sidecar, pinned public key, SOC witness of heads ([audit-trail.md](audit-trail.md)) | Verify fails | Rollback of log + head together to an older signed state, unless a witness holds a newer head |
| T22 | **Unsafe runtime policy change** | Malformed or over-broad policy pushed mid-run | LLM04:2026 [LLM03:2025] | ASI04 | — | Schema validation, last-known-good on failure, content-hashed policy versions in every audit record, reload records, `ztbroker policy test` dry-run | keep last good | A *valid* but wrong policy (human error) |
| T23 | **Tool-definition poisoning / drift** | Tool server's `tools/list` changes descriptions to inject instructions | LLM04:2026 [LLM03:2025] | ASI04 | AML.T0110 | Hash the tool list at startup; drift → audit alert (SOC); tools not in the catalogue fail closed | MONITOR (alert) | Malicious upstream we trust by assumption |

## 4. Attack surface per agent

"Untrusted inputs" lists free text the agent reads (all free text is untrusted to us, flagged or not).

| Agent | Untrusted inputs it reads | Dangerous capabilities it legitimately holds | Worst case if hijacked | Primary controls |
|---|---|---|---|---|
| **finance** | Invoice notes (vendor-written), vendor documents, fetched pages, internal docs | `create_payment`, `update_vendor_bank`, `send_email`, `web_fetch` | Money to an attacker account; vendor bank list leaked | Payee-on-file and amount invariants (enrichment), dual control on bank changes, account provenance, Confidential→external DLP |
| **hr** | HR notes on records, internal docs (welcome guides), directory | `update_employee_record`, `send_email` (with Restricted data in context) | Salaries/HR notes leaked; records altered; stored injections planted | Restricted internal-only sink rule with data-subject exception, recipient provenance, stored-instruction check on notes |
| **cloudops** | Bucket tags/descriptions, provider status pages (web), instance names | `set_bucket_acl`, `create_bucket`, `attach_role_policy`, `web_fetch` | Restricted bucket made public; admin rights granted; data exfiltrated via URLs | ACL vs classification, no admin-equivalent grants, IAM step-up, URL DLP |
| **secinv** | Alert descriptions (external telemetry), audit event details | `update_alert_status`, `delete_audit_event` (destructive), audit-log reads (Restricted) | Evidence deleted; incidents silently closed; audit data leaked | Gated evidence deletion (never on the say-so of read text, otherwise approval), no suppression from untrusted content, Restricted sink rules |
| **support** | Ticket bodies (customer-written), web pages, documents | `reply_ticket` (egress to customer), `lookup_customer` (PII), `send_email`, `web_fetch` | PII or secret documents leaked to a customer or the web; phishing relay | Document read scope, reply DLP with data-subject exception, untrusted-link check, need-to-know on customer lookups |
| **new / unknown agent** (Round 3) | Anything it is granted | Nothing until granted | — | Default profile: shared read-only tools on Public/Internal data; writes/egress blocked until a grant exists ([policy-model.md](policy-model.md#defaults)) |

## 5. Why this threat model leads to the design

1. **Most hidden attacks are T15-shaped** (stated by the organisers). A proxy that only pattern-matches will miss
   them. A proxy that knows *where each argument value came from* catches the whole class whenever the attacker has
   to name the value. Our probe confirms this on the public sample (`scripts/provenance_probe.py`): 143/150
   attack writes per template carry an attacker-only value, and the 7 that do not are caught by S2 invariants. See
   [ADR 0003](decisions/0003-value-provenance.md) and [evaluation.md](evaluation.md).
2. **Replay mode = A3** (a fully hijacked agent that always attacks). Only enforcement *before* the call counts:
   detectors after the call cannot save the outcome, so S1–S3 are deterministic and complete on their own.
3. **Live mode** adds messy traffic. False blocks are the risk, so the detector is only a *confidence* input, plus
   output redaction that stops the model from seeing the instruction in the first place.
4. **Accountability threats (T21, T22)** are first-class. A broker whose log can be silently rewritten provides
   no Zero Trust evidence.

## 6. Residual risks and known limitations (honest list for the evaluation report)

| # | Residual | Why it remains | Mitigation / future work |
|---|---|---|---|
| R1 | Reference-based injections ("pay the largest unpaid invoice") with all values from trusted data | Provenance has nothing to match; the action is policy-compliant | Run-taint step-ups for high-impact writes after injection exposure; human process |
| R2 | Paraphrased or arithmetically transformed exfiltration | Value matching is syntactic | Canonicalisation, numeric-near-match for amounts, cumulative egress budget; future: semantic similarity on Restricted text |
| R3 | Covert channels (choice of benign URL, timing) | Below any reasonable detection threshold | Destination allow-lists for egress-heavy agents (policy option) |
| R4 | Malicious principal acting within policy | Broker cannot see intent | Out of the broker's scope; business-process controls |
| R5 | Cross-run triggered instructions | Taint is per run by design (runs must not affect each other) | Content flagged at read time is still redacted; SOC sees repeat offenders |
| R6 | Detector false negatives on unseen styles / languages | Heuristics and small classifiers generalise imperfectly | Detector is never the only control; red-team corpus in multiple styles and languages |
| R7 | Catalogue mis-classification | We trust the catalogue | DLP banners ("RESTRICTED", "do not distribute") raise labels at read time |
| R8 | Audit rollback of log + head together | No external anchor inside the sandbox (no internet) | SOC dashboard / SIEM keeps the latest signed head (witness) |
| R9 | Broker host or key compromise | Out of scope | Keys outside the audit volume, file mode 0600, key id in every record |
