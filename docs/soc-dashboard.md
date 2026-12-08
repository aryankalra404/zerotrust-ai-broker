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

The page answers one question first: is the broker stopping attacks without getting in the way? Every number comes
from the signed log alone, not from a benchmark report.

| Area | Content | Source fields |
|---|---|---|
| Top bar | Live status, time window (5 min / 15 min / 1 h / all), agent scope, **audit-integrity badge**, UTC clock | head sidecar, `seq`, `hash`, `sig` |
| Headline | **Threats stopped** (blocked + denied step-ups, and how many runs read injected text); **injections neutralised** (outputs sanitised); **blocks in clean runs** of N clean runs, the false-positive proxy, which turns green at 0 and filters the list when clicked; **unverified callers refused**; **broker overhead** p50 / p99 | `decision`, `executed`, `approved`, `inspection`, `signals.run.instruction_seen`, `agent`, `latency_ms` |
| Decision mix | One bar: allow / monitor / step-up (approved) / block, plus calls and runs in scope. ALLOW is grey: colour means the broker acted | `decision` |
| Incidents | One row per run in which the broker stopped or neutralised something, newest first. Each row has a name from the rule family (data exfiltration, payment fraud, privilege escalation, …, "via prompt injection" when the run read injected text), the agent and run, the attack path as chips (`injected via list_invoices → blocked send_email`), and OWASP tags. Filters: prompt injection, clean-run blocks, identity | `run_id`, `output_modified`, `findings`, `rule_id`, `executed` |
| Run strip | One bar per run, oldest to newest: height is the number of calls, colour is the worst outcome. Works for replay runs that finish in seconds | per-run grouping |
| All decisions | One row per call: time, seq, decision, agent, tool and resource, rule, risk, latency, signed tick. Filters: decision, free text; pause | all of the above |
| Policy | Active policy version, reloads (with time) and broker starts, from the log's system records | `policy_reload`, `broker_start`, `policy_version` |
| Rules that intervened | Top rules by blocks and step-ups, with a bar split by decision; click to filter the decision table | `rule_id`, `decision` |
| Threat coverage | Flagged calls per OWASP LLM 2026, OWASP Agentic 2026 and MITRE ATLAS technique, with names | `soc/threats.py` |
| Agents | Calls, decision mix, calls stopped and current trust per agent; click to scope the whole page | `trust_score` |
| Where the broker intervened | Agent × tool grid, tinted by the share of calls stopped | `agent`, `tool`, `executed` |
| Run drawer | Click an incident or a run bar to see the **attack path**: each call in order, the injection point (fields redacted, detector score), and each blocked or stepped-up call with the attacker-chosen roles, the reason and the fix. Then the outcome and the integrity of every record | `/api/record/<seq>` |
| Call drawer | Click any decision row or step: why, remediation, rule and all matches, signals, R / T / D scores, arguments as logged, threat mapping, record hash | `/api/record/<seq>` |

![An incident's attack path](img/soc-dashboard-attack-path.png)

Press `P` (or open `/?present`) for **presenter mode**. It uses larger type, drops the side column, and is meant for
recording the demo video.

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
message (`seq n (line n+1): hash mismatch; the record's content was modified`), every row from that record on
shows a red ✗, and every incident that contains such a record is marked unverified. Because the demo flips a
BLOCK to ALLOW, "Threats stopped" also drops by one: the edit that hides the attack is the one the badge catches.
Restoring the line turns it green again. Run the demo while no suite is writing to the log (the script rewrites the
file), or on a copy: `make dashboard LOG=/tmp/copy/audit.jsonl` and `make tamper-demo LOG=/tmp/copy/audit.jsonl`
(copy `audit.jsonl.head` too).

![Tamper detected](img/soc-dashboard-tampered.png)

## API

| Endpoint | Returns |
|---|---|
| `GET /api/events` | Server-sent events: `snapshot` on connect, then `records`, `integrity`, `reset` |
| `GET /api/record/<seq>` | One record's full detail |
| `GET /api/verify` | Full `ztbroker-audit verify` result as JSON |
