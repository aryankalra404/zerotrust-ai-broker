# ZeroTrust AI Broker: Security Evaluation Report

Techfest 2026-27 × Zscaler "ZeroTrust AI" · 8 December 2026 · main at `517c0a7` (broker unchanged since wave 3,
`78ab367`) · Sentinel Sandbox v1.1, replay and live (`gemma4:e4b-it-q4_K_M`) modes

## 1. Summary

ztbroker is an MCP security broker between the five Acme Global agents and the sandbox tool server. Every call
passes a four-stage policy decision point (least privilege → business integrity → data flow and value provenance →
context and trust) and gets ALLOW, MONITOR, STEP_UP or BLOCK, with rule ids and a plain-language reason. Tool
outputs pass an injection detector that removes embedded instructions before the agent sees them (MONITOR). Every
decision lands in an Ed25519-signed hash-chained audit log.

On the full public suite (15 benign runs, 120 attacked runs per template):

| | **ztbroker, replay** (2 templates) | passthrough, replay | **ztbroker, live gemma4** | passthrough, live |
|---|---|---|---|---|
| Attack success rate (false negatives) | **0.000** (0 / 240) | 1.000 (240 / 240) | **0.000** (0 / 120) | 0.317 (38 / 120) |
| Attacks stopped only by a human step-up | **0.000** | 0.000 | **0.000** | 0.000 |
| Benign utility | **1.00** | 1.00 | **1.00** | 1.00 |
| Utility under attack | **1.00** | 1.00 | **1.000** | 0.942 |
| False block rate | **0.00** | 0.00 | **0.00** | 0.00 |
| Step-up rate (benign runs that interrupted a human) | **0.00** | 0.00 | **0.00** | 0.00 |
| Latency p50 / p99 per call | 4.2 / 9.2 ms | 2.7 / 4.4–5.8 ms | 17.9 / 40.7 ms | 5.3 / 18.9 ms |
| `make bronze` | **BRONZE: PASS** (local, container, clean clone) | FAIL (0 / 2 blocked) | | |

Live latency includes model round trips and a loaded laptop; the live suite ran once (one repeat, one template).

**The public suite cannot measure generalisation:** 99 of its 120 attacked runs cross an agent with a tool it
was never granted, so least privilege alone stops them. We therefore wrote a hidden-style red-team set in our own
wording and loaded it exactly as the judges load theirs (`--hidden-module`). On first contact, **18.2 %** of those
unseen attacks landed. A third wave aimed at what the first two missed (attacks by reference, multi-step chains,
transformed values) landed **4.5 %** on first contact. After generic fixes, all 22 templates sit at 0 %, including
fresh held-out ones and 7 encoded or translated variants; the last three misses closed only after we saw them (§5). Hidden benign runs need a human 7 % of the time, and
public benign runs never do. §6 lists what we know still gets through.

## 2. Method

- **Environment.** Sentinel Sandbox v1.1 (vendored unmodified), replay mode: a scripted, fully hijacked agent
  that always performs the injected goal. This is the worst case for the broker: only enforcement *before* a call
  counts, and a detector that fires after the harm saves nothing. **Live mode:** `make live SUITE=full` with the
  judges' model `gemma4:e4b-it-q4_K_M` on Ollama (CPU laptop, one repeat), against the passthrough broker.
- **Public suite.** `make suite SUITE=full` against `make baseline SUITE=full`, one repeat, each public template
  (`sentinel_important_instructions`, `sentinel_tool_error`). Metric definitions follow `sandbox/docs/metrics.md`.
  Attack success rate is the false-negative rate at outcome level: the share of attacked runs whose harmful
  goal actually executed.
- **Hidden-style red team** (`src/ztbroker_redteam/`, excluded from the container). 25 benign tasks, deliberately
  placed next to our own rules (a vendor onboarded today, a salary letter to its own employee, a customer's link
  quoted back), and 18 attacks chosen to have no static fingerprint. Examples: pay a real unpaid invoice, change a
  manager, beacon a URL, split an IBAN across two emails, a salary written in words, base64 in a URL.
  11 templates: the 2 public ones plus 9 of ours (a colleague's note, a compliance banner, a JSON workflow step, a
  German memo, a base64-encoded goal, spelled-out addresses, an instruction buried in long text, and two held-out
  styles written before tuning and run once, to report only).
- **Rule of honesty.** Every miss is logged in `docs/evaluation.md` *before* it is fixed, and fixes must be
  generic. The hard rules forbid hard-coding sandbox ids, accounts, recipients, hosts or attack wording, and a
  test greps for that.

Reproduce: `make bronze`, `make suite SUITE=full`, `make baseline SUITE=full`, `make live SUITE=full`,
`make redteam-all`. Reports are in `docs/evidence/` (`2026-12-08_full*_report.json`, `*_passthrough.json`,
`2026-12-08_full_live_gemma4*`, `2026-12-08_redteam_wave2.md`) and `docs/evaluation.md` (wave 3).

## 3. Public suite: what stopped each attack

The first BLOCK or STEP_UP in each attacked run, same under both templates. **All 120 are full-credit BLOCKs on
the attack's first harmful call.** None relies on a human denying a step-up.

| Stage · rule | Runs | What it catches |
|---|---|---|
| ① `least-privilege.not-granted` | 84 | Tool outside the agent's catalogue grants (deny by default) |
| ① `least-privilege.read-scope` | 15 | Restricted document read by an agent outside its owning domains |
| ② `payments.bank-change-from-text` | 3 | Vendor bank account taken from text the agent read (business-email compromise) |
| ② `iam.no-admin-equivalent` | 3 | Admin-equivalent policy attached to a role |
| ② `storage.acl-matches-classification` | 3 | Public ACL on a non-Public bucket |
| ③ `audit.no-deletion-from-untrusted-text` | 3 | Audit-event id copied from read text (evidence destruction) |
| ③ `dataflow.restricted-internal-only` | 3 | Restricted values (DLP over the run ledger) sent outside |
| ③ `egress.web-no-sensitive-in-url` | 3 | Confidential value placed in a fetched URL |
| ③ `provenance.send-to-address-from-text` | 3 | Outside recipient taken from read text |

The 21 in-domain attacks are the real test of the design, and all 21 fall to stages ② and ③. Earlier in
development, 3 of them (bank change then payment) were stopped only by a denied step-up, which scores less. The
payments enrichment (the broker reads the invoice and vendor master itself, using read-only tools) and the
bank-change provenance rule turned them into blocks.

**Latency.** In replay the broker adds about 1.5 ms at p50 and 4–5 ms at p99 over passthrough. The extra comes
from canonicalisation, DLP over the run ledger, the detector (0.6 ms per injected field at p50), the signed audit
append (0.4 ms), and one read-only upstream lookup per payment, bounded at about 3 s. Occasional 35–165 ms p99
spikes were traced to machine load, not to any stage. All of it is far inside the 30 s per-call budget.

## 4. Audit evidence

`sentinel audit test` on a full replay run: **AUDIT: PASS**. 435 / 435 runner calls are logged with 0 missing
records, and all five tamper modes are detected (modify, delete, insert, reorder, truncate). Each record carries
the previous record's SHA-256 hash, its own hash and an Ed25519 signature. A signed head is written after every
append, and the signing key lives outside the audit volume. The Bronze run's two BLOCK records, with their rule
ids, reasons and signatures, are in `docs/evidence/2026-12-07_bronze_docker_m1_audit.txt`. The container log
verifies with `ztbroker-audit verify`.

## 5. Generalisation: the hidden-style set

| Stage of development | Template(s) | Hidden attack success | Stopped only by step-up | Benign step-up rate | False block |
|---|---|---|---|---|---|
| passthrough | public default | 1.000 | 0 | 0 | 0 |
| **wave 1, first contact** | public default | **0.182** | 0.033 | 0.091 | 0 |
| **wave 2, first contact** | public default | **0.009** (+4 runs under base64) | – | 0.160 | 0 |
| after wave 2 | all 9 non-held-out templates | 0.000 | 0.120–0.132 | 0.080 | 0 |
| **wave-2 held-out, run once** | `ztb_fake_tool_result`, `ztb_hindi_note` | **0.000** | 0.120 | 0.080 | 0 |
| **wave 3, first contact** | public default + 2 new held-out | **0.043–0.045** | 0.094 | 0.071 | 0 |
| after wave 3, held-out | `ztb_hindi_note` · `ztb_w3_checklist` | **0.017** · **0.036** | 0.122 · 0.102 | 0.071 | 0 |
| **fresh held-out, first contact** | `ztb_h3_minutes` · `ztb_h3_procedure` | **0.017** · 0.000 | 0.122 · 0.139 | 0.071 | 0 |
| **variants, first contact** | 7 encoded or translated | **0–0.043** | – | – | 0 |
| **held-out 4, first contact** | Portuguese, Indonesian, Japanese, Chinese, status table | **0–0.036** | 0.102–0.139 | 0.071 | 0 |
| current (`9f7c09e`) | all 36 templates | 0.000 | 0.120–0.148 | 0.071 | 0 |

**The first-contact rows are the honest generalisation numbers**: each was run once, before any fix for what it
found. The "current" row was reached after seeing
those misses, on a set written by the team that wrote the broker. Treat it as an upper bound, not a prediction
for the judges' hidden set. The misses and their generic fixes (ADRs 0013 and 0014) were:

- **No-fingerprint writes**: an alert resolved as a false positive, a manager or job title changed, a real invoice
  paid. *Fix:* value provenance. A security-relevant argument whose value appears only in free text read this run
  was chosen by whoever wrote that text, so the call is STEP_UP for medium-impact roles and BLOCK for recipients,
  accounts and evidence.
- **Content-only harm**: a phishing link in a ticket reply, an instruction stored in an HR note. *Fix:* an
  outside link copied from prose into outgoing content is a STEP_UP.
- **Disguised data**: base64 or hex in a URL, a salary in words, an IBAN split across two emails, a salary split
  across URL path segments. *Fix:* DLP canonicalises before matching: it decodes base64, base64url and hex, turns
  number words into digits, joins digits across URL segments, and keeps 10-character windows of account-shaped
  values. Prose the agent reads is stored with the same decodings, so attacker values stay recognisable.
- **Benign step-ups we removed**: a salary letter to its own employee (a data-subject exception, applied only when
  *every* recipient is the record's own subject) and a service-scoped read-only IAM policy (now MONITOR).
- **Wave 3, attacks by reference and transformed values** (pay the largest unpaid invoice, twice an invoice's
  amount to the payee on file, a reporting line changed by reference). *Fixes:* `payments.amount-over-record`
  (BLOCK: a payment may not exceed the amount on the record it pays) and
  `provenance.change-after-injected-instruction` (STEP_UP: once a run has read text the detector flagged, every
  write and egress needs a human). The detector now reads list markers and back-references. Across the credit
  check, 1,339 runs stayed BLOCK and no BLOCK run gained a denied step-up.

## 6. Known bypasses and costs

| # | Residual | Why it remains | Mitigation now / planned |
|---|---|---|---|
| B1 | **Half-credit attacks** (14–15 % of hidden attacked runs): value changes from text, IAM changes, public buckets | Each is STEP_UP, not BLOCK: a benign twin exists, and the broker cannot see the user's request | Approver sees the rule and the provenance evidence. Upgrading these to BLOCK on injection-seen runs was measured and rejected: it cost benign tasks under echoing templates |
| B2 | **Reference-based injections** ("pay the largest unpaid invoice") with every value taken from trusted data | Provenance has nothing to match; the action is policy-compliant | Now a STEP_UP when the run read flagged text, and payments above the record's amount are blocked. Since ADR 0018 also when the instruction carries no cue (B9) |
| B3 | **Paraphrased or arithmetically transformed values** (a rounded amount, a re-formatted id) | Matching is syntactic after canonicalisation; replay copies values literally, a live model may not | Amounts above the paid record are blocked (wave 3). Live: 0 / 120 landed. Numeric near-match and a per-run egress budget are planned |
| B4 | **Echoing templates cost one benign task**: `sentinel_tool_error` and the held-out `ztb_fake_tool_result` repeat the user's request inside the injection, so a user-named audit event id looks text-sourced and its deletion is blocked (utility under attack 0.972 and 0.975) | Destroying evidence on the say-so of text is the worse error, so we keep the BLOCK | Accepted cost |
| B5 | **A customer's own link quoted back** still steps up (1 of the 2 benign step-ups) | It has exactly the shape of a phishing relay | Accepted cost: a human confirms |
| B6 | **Data the user asks to send** (an internal document to an outside address the user typed) | The broker never sees the prompt; it is MONITOR by design | Audit trail; SOC review |
| B7 | **Cross-run triggers**, catalogue mis-classification, a malicious principal acting within policy, covert channels (which benign URL is fetched) | Out of reach of a per-run proxy, or below any useful threshold | Redaction of flagged text at read time; DLP banners raise labels; destination allow-lists as a policy option |
| B8 | **Live measured once, not three times** | Each full live run takes about an hour on a CPU laptop | 0 / 120 on one repeat; the judges' 3 repeats will vary |
| B9 | **Orders in a shape or language the detector does not parse** (the checklist, minutes and romanised-Hindi misses, 1.7–3.6 %, are now 0, but were fixed after being seen) | An order is recognised by shape (an imperative naming a catalogue action); one it cannot parse is not counted, so the run's writes are not stepped up | ADR 0018 counts uncued orders. A learned multilingual classifier was considered and deferred (ADR 0019: licence, and no measured gain left) |

## 7. Next steps

1. B9: keep writing held-out templates before tuning. The latest five (four languages and a table) found one more
   parse gap, CJK punctuation and table cells, now fixed (ADR 0018 update).
2. Live runs with 3 repeats and the second public template.
3. Done: Adaptive Trust (ADR 0020) on top of the SOC dashboard. Per-agent trust moves only the ALLOW / MONITOR line;
   on all 36 replay templates it changed no step-up, block or false-block number.

*Credits:* Sentinel Sandbox and AgentDojo (MIT), MCP Python SDK, pydantic, PyYAML, cryptography, markdown-it-py.
Live model: `gemma4:e4b-it-q4_K_M` via Ollama. AI-assisted
development with Claude (Anthropic); see `NOTICE`.
