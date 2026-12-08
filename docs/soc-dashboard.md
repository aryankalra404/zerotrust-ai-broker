# SOC dashboard

A real-time security-operations console for the broker, built on its signed audit log. Design decision:
[ADR 0017](decisions/0017-soc-dashboard.md).

![SOC dashboard during a full suite run](img/soc-dashboard.png)

## Run it

```bash
make dashboard                 # http://127.0.0.1:8300, tails $ZTB_AUDIT_LOG (default audit/audit.jsonl)
make bronze                    # in another terminal: decisions stream in as the suite runs
```

Options: `make dashboard LOG=path/to/audit.jsonl PORT=8301`, or run `ztbroker-dashboard --help` (`--pubkey`,
`--fingerprint`, `--host`). Against the container, point `LOG` at the mounted audit volume.

It is a separate, read-only process. It never calls the broker, the tool server, the approver or the admin API,
and never reads agent tokens. Stopping it changes nothing in enforcement.

## What it shows

| Area | Content | Source fields |
|---|---|---|
| Top bar | Live status, log path, time window (5 min / 15 min / 1 h / all), **audit-integrity badge**, UTC clock | head sidecar, `seq`, `hash`, `sig` |
| KPI strip | Tool calls and rate; allow / monitor / step-up (approved · denied) / block counts and shares; threats stopped (blocked + denied step-ups); outputs sanitised; broker latency p50 / p99 | `decision`, `executed`, `approved`, `inspection`, `latency_ms` |
| Decision stream | One row per call: time, seq, decision, agent, tool, resource, rule, R / T / D, latency, run, verified tick. Filters: decision, agent, run, free text; pause | all of the above, `rule_id`, `risk_score`, `trust_score`, `decision_score`, `run_id` |
| Timeline | Decisions per time bin, stacked by decision | `ts`, `decision` |
| Flagged events | A card per non-ALLOW decision: what was stopped, the rule, the explanation, the remediation, the signals triggered and the OWASP LLM / OWASP Agentic / MITRE ATLAS mapping | `reason`, `remediation`, `signals`, `policy_ids`, `inspection.findings` |
| Agents | Calls, decision mix, current trust, risk p95 and trust history per agent; R / T / D per call for the selected agent | `trust_score`, `risk_score`, `decision_score` |
| Agents × tools | Heatmap of calls, coloured by each cell's most frequent decision | `agent`, `tool`, `decision` |
| Detail drawer | Click any row, card or chart point: the full explanation card, scores, all policy matches, arguments as logged, output-inspection findings, record hash | `/api/record/<seq>` |

Scores follow [decision-engine.md](decision-engine.md): R is the risk score, T the agent's trust in this run, and
D = R + ¼ (100 − T) the decision score compared against the thresholds.

## Audit integrity and the tamper demo

The badge runs the same checks as `ztbroker-audit verify`, incrementally: seq continuity, the `prev` chain, each
record's SHA-256 and Ed25519 signature, then the signed head. It also re-hashes the part of the file it has already
verified, so editing an old line is caught, and it remembers the highest signed head it has seen, so cutting the log
back to an older signed state is reported as a rollback. Clicking the badge runs the full `verify_log` on the file.

```bash
make tamper-demo               # flips a mid-log BLOCK to ALLOW in audit/audit.jsonl ("hide the attack")
make tamper-demo RESTORE=1     # puts the original line back
```

Within a second the badge turns red with the record that broke (`TAMPERED · SEQ n`), a banner gives the verifier's
message (`seq n (line n+1): hash mismatch; the record's content was modified`), and every row from that record on
shows a red ✗. Restoring the line turns it green again. Run the demo while no suite is writing to the log (the
script rewrites the file), or on a copy: `make dashboard LOG=/tmp/copy/audit.jsonl` and
`make tamper-demo LOG=/tmp/copy/audit.jsonl` (copy `audit.jsonl.head` too).

![Tamper detected](img/soc-dashboard-tampered.png)

## API

| Endpoint | Returns |
|---|---|
| `GET /api/events` | Server-sent events: `snapshot` on connect, then `records`, `integrity`, `reset` |
| `GET /api/record/<seq>` | One record's full detail |
| `GET /api/verify` | Full `ztbroker-audit verify` result as JSON |
