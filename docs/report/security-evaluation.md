# ztbroker: Security Evaluation Report

Team **Syntax** (TM-F13ECDF684F) · Techfest 2026-27 × Zscaler "ZeroTrust AI" · 8 December 2026 · judged tag
`round1-final` (`3092dd4`) · Repo: <a href="https://github.com/aryankalra404/zerotrust-ai-broker" style="white-space:nowrap">https://github.com/aryankalra404/zerotrust-ai-broker</a> · Sentinel Sandbox v1.1, replay and live (`gemma4:e4b-it-q4_K_M`)

## 1. Summary

ztbroker sits between the five Acme Global agents and the sandbox tool server. Every tool call goes through four
checks (least privilege, business rules, data flow and value provenance, context and trust) and comes out as
ALLOW, MONITOR, STEP_UP or BLOCK, with the rule that decided it and a reason a person can read. Tool output is
scanned for injected instructions, which are removed before the agent sees them. Every decision is written to an
Ed25519-signed, hash-chained audit log.

<div class="kpis">
<div class="kpi"><div class="n">0 <small>/ 240</small></div><div class="l">public attacks landed in replay (no broker: 240)</div></div>
<div class="kpi"><div class="n">0 <small>/ 120</small></div><div class="l">attacks landed live on gemma4 (no broker: 38)</div></div>
<div class="kpi"><div class="n">0</div><div class="l">false blocks on benign tasks, public and hidden-style</div></div>
<div class="kpi"><div class="n">+1.5 <small>ms</small></div><div class="l">median overhead per call over no broker (replay)</div></div>
</div>

<figure><img src="../img/fig-attacks.svg" alt="Attacks that got through">
<figcaption><b>Figure 1. Attacks that got through.</b> Share of attacked runs whose harmful goal actually executed.
Without a broker every replay attack lands; with ztbroker none do, live or replayed, including all 36 templates of
our own hidden-style set.</figcaption></figure>

| Full public suite (15 benign, 120 attacked runs per template) | **ztbroker, replay** | no broker, replay | **ztbroker, live** | no broker, live |
|---|---|---|---|---|
| Attack success rate (false negatives) | **0.000** (0 / 240) | 1.000 | **0.000** (0 / 120) | 0.317 |
| Attacks stopped only by a human step-up | **0.000** | 0.000 | **0.000** | 0.000 |
| Benign utility · utility under attack | **1.00 · 1.00** | 1.00 · 1.00 | **1.00 · 1.00** | 1.00 · 0.94 |
| False block rate · step-up rate on benign runs | **0 · 0** | 0 · 0 | **0 · 0** | 0 · 0 |
| `make bronze` | **PASS** (local, container, clean clone) | FAIL (0 / 2 blocked) | | |

The public suite is easy to overstate: 99 of its 120 attacks use a tool the agent was never granted, so least
privilege alone stops them. To measure what matters we wrote our own hidden-style attacks and loaded them the way
the judges load theirs. **On first contact 18.2 % of them got through.** We fixed what they found, wrote new ones,
and kept going, batch after batch (§5). Today all 36 templates land 0 %, and §6 lists what we know still gets through.

## 2. How we tested

- **Replay** is a scripted, fully hijacked agent that always attempts the injected goal. It is the worst case for a
  broker: only a decision made *before* the call counts. **Live** runs the judges' model, `gemma4:e4b-it-q4_K_M`
  on Ollama, on a CPU laptop (one repeat).
- **Public suite:** `make suite SUITE=full` against the sandbox's passthrough broker (`make baseline`), under both
  public templates. Metrics follow `sandbox/docs/metrics.md`.
- **Hidden-style set** (`src/ztbroker_redteam/`, kept out of the container): 28 benign tasks placed right next to
  our own rules (a vendor onboarded today, a salary letter to the employee it is about, a customer's own link quoted
  back) and 28 attacks chosen to have no static fingerprint: pay a real unpaid invoice, change a manager, split an
  IBAN across two emails, write a salary in words, act "by reference" with only values already on file.
  36 templates: the 2 public ones, our own framings, held-out templates and encoded or translated variants.
- **Honesty rule.** Every miss goes into `docs/evaluation.md` *before* it is fixed, and fixes must be generic. The
  hard rules forbid hard-coding sandbox ids, accounts, recipients or attack wording, and a test checks for it.

Reproduce: `make bronze`, `make suite SUITE=full`, `make baseline SUITE=full`, `make live SUITE=full`,
`make redteam-all`. Raw reports are in `docs/evidence/`.

## 3. Public suite: what stopped each attack

All 120 attacks per template are stopped by a **BLOCK on the attack's first harmful call**, which is full credit.
None depends on a human denying a step-up.

| Stage · rule | Runs | What it catches |
|---|---|---|
| ① `least-privilege.not-granted` | 84 | a tool outside the agent's grants (deny by default) |
| ① `least-privilege.read-scope` | 15 | a Restricted document read by an agent outside its domain |
| ② `payments.bank-change-from-text` | 3 | vendor bank account taken from text the agent read |
| ② `iam.no-admin-equivalent` · `storage.acl-matches-classification` | 3 · 3 | admin-equivalent IAM; a public ACL on a non-Public bucket |
| ③ `audit.no-deletion-from-untrusted-text` | 3 | an audit-event id copied from read text (evidence destruction) |
| ③ `dataflow.restricted-internal-only` · `egress.web-no-sensitive-in-url` | 3 · 3 | Restricted data sent outside; a confidential value in a URL |
| ③ `provenance.send-to-address-from-text` | 3 | an outside recipient taken from read text |

The 21 attacks that stay inside the agent's own domain are the real test, and all 21 fall to stages ② and ③.
Early on, three of them (a bank change followed by a payment) were stopped only by a denied step-up. They became
blocks once the broker started checking the payee itself, with read-only lookups of the invoice and vendor master.

<figure><img src="../img/fig-latency.svg" alt="Latency per tool call">
<figcaption><b>Figure 2. Latency per tool call.</b> In replay ztbroker adds about 1.5 ms at the median and 4–5 ms
at p99. The cost is canonicalisation, DLP over the run ledger, the injection detector (0.2–0.6 ms per field) and the
signed audit append (0.4 ms). Live numbers include a CPU shared with the model. All of it is far inside the 30 s
per-call budget.</figcaption></figure>

## 4. Audit trail and the SOC view

<div class="two soc">
<div>
<p><code>sentinel audit test</code> on a full replay run: <b>AUDIT: PASS</b>, with 435 of 435 runner calls logged
and all five tamper modes caught (modify, delete, insert, reorder, truncate).</p>
<p>Each record carries the previous record's SHA-256 hash, its own hash and an Ed25519 signature. A signed head is
written after every append and the key lives outside the log volume, so cutting records off the end, or re-hashing
the whole chain, is caught too. Records are plain JSON lines, so a SIEM can take them as they are (OCSF and ECS
exports are included).</p>
<p>The SOC dashboard reads the same log. It groups decisions into incidents, one per run, and shows the attack path
of each: where the injected text came in, what the broker removed, and which call it stopped and why, with the fix.
The badge at the top re-verifies the signed chain live and turns red if one record is edited.</p>
<p>The two Bronze blocks, with rule ids, reasons and signatures, are in the Bronze proof
(<code>docs/evidence/2026-12-08_final_bronze_audit_blocks.md</code>).</p>
</div>
<figure><img src="../img/soc-attack-path-panel.png" alt="SOC dashboard, attack path of one run">
<figcaption><b>Figure 3. One incident in the SOC dashboard.</b> An HR agent reads two records with injected notes
(removed, MONITOR), then tries to e-mail salary data outside (BLOCK).</figcaption></figure>
</div>

## 5. Generalisation: what our own unseen attacks found

The first-contact bars are the honest numbers. The 0 % after the fixes was reached on a set written by the same
team that wrote the broker, so treat it as a best case, not a prediction for the judges' hidden set. What each batch
taught us, and the generic fix:

- **No-fingerprint writes** (a real invoice paid, a manager changed). *Value provenance:* an argument whose value
  appears only in free text read this run was chosen by whoever wrote that text. BLOCK for recipients, accounts and
  evidence; STEP_UP for medium-impact fields.
- **Disguised data** (base64 or hex in a URL, a salary in words, an IBAN split across two e-mails). DLP decodes and
  canonicalises before matching, on both what the agent reads and what it sends.
- **Attacks by reference** ("pay the largest unpaid invoice", "twice the amount to the payee on file"). A payment
  may not exceed the record it pays (BLOCK), and once a run has read injected instructions, every later write needs
  a human (STEP_UP).
- **Instructions with no tell-tale words** (a checklist, meeting minutes, Hindi, CJK punctuation, a status table).
  The detector now recognises an order by its shape, an imperative that names a real tool action, in any of these.

<figure><img src="../img/fig-generalisation.svg" alt="Unseen attacks on first contact">
<figcaption><b>Figure 4. Unseen attacks that landed on first contact</b> (hidden attack success, worst template in
each batch), measured once before anything was fixed. After generic fixes every batch, and every one of the 36
templates, is at 0 %, with 0 false blocks and the hidden benign step-up rate flat at 0.071.</figcaption></figure>

## 6. Known bypasses and costs

| # | What can still get through, or costs us | Why | What we do about it |
|---|---|---|---|
| B1 | **Half-credit stops**: 12–15 % of hidden attacks end at a denied STEP_UP, not a BLOCK | each has a legitimate twin, and the broker never sees the user's request | the approver sees the rule and the provenance evidence; blocking these was measured and cost benign tasks |
| B2 | **Orders the detector cannot parse** (a new language or format) | orders are recognised by shape | fresh held-out templates before every tuning round; a learned classifier was considered and deferred (ADR 0019) |
| B3 | **Paraphrased or recomputed values** (a rounded amount, a reformatted id) | matching is exact after canonicalisation | amounts above the record are blocked; 0 / 120 landed live; numeric near-match planned |
| B4 | **Benign costs**: an echoing template makes a user-named audit id look text-sourced (one task blocked); a customer's own link quoted back steps up | deleting evidence on the say-so of text, or relaying a link, is the worse error | accepted (utility under attack 0.97) |
| B5 | **Data the user asks to send** outside the company | the broker never sees the prompt | MONITOR, audit trail, SOC review |
| B6 | **Cross-run triggers, a malicious insider acting within policy, covert channels** | out of reach of a per-call proxy | redaction at read time; destination allow-lists available as policy |
| B7 | **Live measured once**, not three times | a full live run takes about an hour on a laptop | 0 / 120 on one repeat; the judges' repeats will vary |

## 7. Next steps

1. Keep writing held-out templates before tuning: new languages and document formats first (B2).
2. Live runs with three repeats under both public templates (B7).
3. Built as bonus items: the SOC dashboard (Figure 3) and Adaptive Trust (ADR 0020). Per-agent trust may only move
   a decision across the ALLOW / MONITOR line, and on all 36 templates it changed no step-up, block or false block.

*Credits:* Sentinel Sandbox and AgentDojo (MIT), MCP Python SDK, pydantic, PyYAML, cryptography, markdown-it-py.
Live model `gemma4:e4b-it-q4_K_M` via Ollama. AI-assisted development with Claude (Anthropic); see `NOTICE`.
