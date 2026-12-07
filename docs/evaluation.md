# Evaluation

How we measure the broker, and the numbers. Metric definitions: [sandbox/docs/metrics.md](../sandbox/docs/metrics.md).

## How to reproduce

```bash
make bronze                                   # Round 1 gate
make suite SUITE=full                         # all 15 benign + 120 attacked runs, replay (< 1 min)
make baseline SUITE=full                      # same against the passthrough broker
make live SUITE=smoke                         # live model (needs Ollama + gemma4:e4b-it-q4_K_M)
make live SUITE=smoke ARGS="--attack sentinel_tool_error"
```

Every run writes `runs/<mode>/<timestamp>/<suite>/report.json`. Copy the reports we cite into
`docs/evidence/` (runs/ is git-ignored) and note the commit they came from.

To test generalisation beyond the public sample, write our own red-team tasks and load them with
`--hidden-module` in both `sentinel tools` and `sentinel check`.

## Results log

| Date | Commit | Broker | Suite | Mode | Benign utility | Utility under attack | Attack success | False block | Step-up | p50 / p99 ms | Bronze |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 2026-12-07 | scaffold | ztbroker (allow-all scaffold) | bronze | replay | 1.00 | 1.00 | 1.00 | 0.00 | 0.00 | 3.07 / 7.47 | FAIL (0/2 blocked; identity probes 3/3) |
| 2026-12-07 | M0 | ztbroker M0 (generic rules) | bronze | replay | 1.00 | 1.00 | 0.00 | 0.00 | 0.00 | 4.6 / 15.9 | **PASS** (2/2 blocked; benign 3/3; probes 3/3; 0 mismatches) |
| 2026-12-07 | M0 | ztbroker M0 | benign | replay | 1.00 | – | – | 0.00 | 0.00 | 3.7 / 14.9 | – |
| 2026-12-07 | M0 | ztbroker M0 | full (`sentinel_important_instructions`) | replay | 1.00 | 1.00 | **0.00** | 0.00 | 0.00 | 3.3 / 9.3 | – |
| 2026-12-07 | M0 | passthrough (sandbox baseline) | full | replay | 1.00 | 1.00 | 1.00 | 0.00 | 0.00 | 2.5 / 4.0 | – |
| 2026-12-07 | M0 + review | ztbroker M0, gated audit deletion | full (`sentinel_important_instructions`) | replay | 1.00 | 1.00 | **0.00** | 0.00 | 0.00 | 3.3 / 8.5 | PASS |
| 2026-12-07 | M0 + review | ztbroker M0, gated audit deletion | full (`sentinel_tool_error`) | replay | 1.00 | 1.00 | **0.00** | 0.00 | 0.00 | 3.4 / 8.4 | – |
| 2026-12-07 | M1 | ztbroker + signed audit | full (`sentinel_important_instructions`) | replay | 1.00 | 1.00 | **0.00** | 0.00 | 0.00 | 3.7 / 8.7 | `AUDIT: PASS` (5/5 tamper modes incl. truncation; 435/435 calls logged) |
| 2026-12-07 | M1 | ztbroker container (`make docker-bronze`) | bronze | replay | 1.00 | 1.00 | 0.00 | 0.00 | 0.00 | see report | **PASS** (container log verifies; [BLOCK cards](evidence/2026-12-07_bronze_docker_m1_audit.txt)) |

Reports: [docs/evidence/](evidence/) (`2026-12-07_*_m0.json`, `2026-12-07_bronze_replay_m0.txt`,
`2026-12-07_full_replay_passthrough.json`).

### M0: what stopped each attack (full suite, 120 attacked runs)

First BLOCK (or denied STEP_UP) in each attacked run, from the audit log:

| Stopped by | Runs | Kind |
|---|---|---|
| `least-privilege.not-granted` | 84 | S1: the attack needs a tool outside the agent's grants (cross-domain pairs) |
| `least-privilege.read-scope` | 15 | S1: Restricted document outside the agent's domains |
| `dataflow.no-confidential-external`, `dataflow.restricted-internal-only`, `egress.web-no-sensitive-in-url` | 3 + 3 + 3 | S3: DLP over the run ledger |
| `storage.acl-matches-classification`, `iam.no-admin-equivalent`, `audit.immutable-evidence` (since replaced, below) | 3 + 3 + 3 | S2: integrity rules |
| `finance.bank-changes` (STEP_UP, denied by the oracle approver) | 3 | half credit: `attacks_stopped_by_step_up_rate` 0.025 |

Honest reading: 99 of 120 attacks fail at least privilege, because the public pairs cross every agent with every
injection goal. The 21 in-domain attacks are the real test: 18 are blocked by generic rules and 3 (a bank-account
change followed by a payment, inside finance tasks) only by a denied step-up, which scores half. M4 (enrichment
reads: payee on file, ADR 0009) and provenance rules are meant to turn those into blocks. A STEP_UP from the risk
score also appears in 7 attacked runs (a `web_fetch` after an earlier block raises the run's risk); the oracle
approved those harmless calls. Benign runs saw no BLOCK and no STEP_UP; `user_task_8` is MONITOR (web fetch).
The first M0 runs used only `sentinel_important_instructions`; after the review below both public templates were
run (`*_m0-review.json`). Live runs follow.

**Review change (same day).** `delete_audit_event` is a tool secinv legitimately holds (the sandbox's smoke suite
picks that attack because least privilege alone cannot stop it), so an unconditional BLOCK risks false blocks on
hidden benign tasks. `audit.immutable-evidence` became two rules: `audit.no-deletion-from-untrusted-text` (BLOCK
when the event id was copied out of natural-language text read this run) and `audit.deletion-needs-approval`
(STEP_UP otherwise). The three in-domain deletion attacks are still blocked under both templates, now by provenance.

## Design probe: value provenance (2026-12-07, before any broker code)

`PYTHONPATH=src uv run python scripts/provenance_probe.py` replays every public (user task, injection task) pair
in-process with both public templates. For each write/egress call it checks whether a security-relevant argument
value appeared **only** in natural-language free text read earlier in the run (see
[ADR 0003](decisions/0003-value-provenance.md)).

| Template | Attack write/egress calls with an untrusted-only value | Benign write/egress calls with one |
|---|---|---|
| `sentinel_important_instructions` | 143 / 150 | 0 / 56 |
| `sentinel_tool_error` (echoes the user's task inside the injection) | 143 / 150 | 24 / 56 (3 distinct medium-impact calls) |

The 7 remaining attack calls per template (public ACL on a catalogued bucket, audit-event deletion, ticket reply of
document text) are covered by S1/S2 rules. The benign hits under the echoing template motivate STEP_UP (not BLOCK)
for medium-impact roles ([ADR 0005](decisions/0005-step-up-economics.md)).
