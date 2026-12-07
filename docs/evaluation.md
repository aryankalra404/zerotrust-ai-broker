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
