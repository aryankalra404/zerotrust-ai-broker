# ADR 0017: Real-time SOC dashboard as a read-only audit-log witness

Status: accepted (2026-12-08). Refines the dashboard half of [ADR 0010](0010-bonus-soc-adaptive-trust.md).

## Context

The bonus (up to +10 %) asks for a real-time SOC dashboard. It must not slow down or change the broker, must run in
the judges' offline container (4 CPUs, 8 GB, no internet), must never touch the admin API, the approver, the tool
server or agent tokens, and should make the audit trail's integrity visible. ADR 0010 planned Starlette + SSE.

## Decision

- **A separate process that only reads the audit log** (`ztbroker-dashboard`, `make dashboard`, port 8300). The
  broker does not know it exists; the dashboard opens the log and the head sidecar read-only and never connects to
  any sandbox service. The only broker change is a `latency_ms` field (time spent in `decide()` + `inspect()`,
  i.e. broker overhead without the tool or the approver), which the dashboard reports as p50/p99.
- **Standard library HTTP + server-sent events**, not Starlette: `http.server.ThreadingHTTPServer`, one poller
  thread (every 250 ms) and one bounded queue per browser. No new dependency, nothing to vendor, no build step.
  SSE (not WebSocket) because the flow is one-way and `EventSource` reconnects by itself and gets a fresh snapshot.
- **Plain HTML/CSS/JS**, system fonts, hand-drawn SVG charts. No CDN, no framework. Every value from the log is
  inserted as text, never HTML: tool arguments carry attacker-written strings. The page is served with
  `Content-Security-Policy: default-src 'self'`.
- **Incremental verification, identical to `ztbroker-audit verify`** (`soc/feed.py`): each new line is checked for
  seq, prev, hash and Ed25519 signature with the same primitives and the same messages, then the signed head. Tests
  run every sandbox tamper mode against both and require the same failing line and message. The badge's click runs
  the real `verify_log` on the whole file.
- **Catching edits behind the tail.** A tailer only reads new bytes, so an edit to an old line would go unseen. The
  feed keeps a SHA-256 of the bytes it has verified and re-hashes that prefix (at most once a second) when the
  file changes; on a mismatch, a shrink or an inode change it re-verifies from the start, which names the first bad
  record (`TAMPERED · SEQ 57`).
- **Witness.** The head is read before the log, so it never names a record the feed has not read. The feed keeps
  the highest signed head it has seen for this log; a log later cut back to an older, genuinely signed state (old
  log + old head, which a standalone verify accepts) is reported as a rollback. This is the CT-style witness
  `audit-trail.md` §4 relies on.
- **Key pinning.** If `$ZTB_KEY_DIR/audit_ed25519.pub` exists it is pinned (key substitution then fails at seq 0);
  `--pubkey` / `--fingerprint` override; otherwise the key in `log_start` is trusted and the badge says so.
- **OWASP / ATLAS on the cards** come from a small map keyed by our own rule-id families (`soc/threats.py`), taken
  from the threat register in `threat-model.md`. It is display-only; the broker's records are unchanged.
- **Scale.** The stream payload omits detail-only fields (arguments, all policy matches, finding scores and spans),
  which the drawer fetches per record from `/api/record/<seq>`. A 20 000-record log loads in about a second; the
  page renders the newest 400 matching rows and the newest 300 incidents.
- **Incidents, not events (revision, 2026-12-08).** The first layout led with per-call counts and a wall of event
  cards. "Blocked 44 %" read like over-blocking, and the main result, attacks stopped with clean runs left alone,
  wasn't on screen. The console now answers that first. Calls are grouped by `run_id` into incidents, using generic
  evidence only: a run *read injected text* when one of its outputs was sanitised or a call carries
  `run.instruction_seen`. What was stopped comes from `decision`, `executed` and `approved`, and the incident's
  name from the rule family (`soc/static/app.js`, keyed by our own rule-id prefixes, never by sandbox data). The
  headline is the five numbers a reviewer asks about: threats stopped, injections neutralised, blocks in clean runs
  (the false-positive proxy, with its denominator), unverified callers refused, and broker overhead. Every number
  comes from the signed log; nothing comes from the benchmark's own report. A run's drawer shows the attack path
  (injection point → hijacked call → rule, reason, attacker-chosen roles, fix). Colour carries state only: ALLOW is
  neutral grey. Presenter mode (`P`, or `?present`) enlarges the type and hides the side column for the demo video.
  The stream now keeps the sanitised field names and the `run.instruction_seen` flag on ALLOW calls, since the
  grouping depends on them.

## Consequences

- Zero risk to the broker's latency or behaviour: a crashed or slow dashboard changes nothing in enforcement.
- The dashboard can run beside the container (mount the audit volume read-only) or inside it on another port.
- What it cannot see: the agent's prompt, the tool output (only its hash is in the stream), and anything a broker
  never logged. A host attacker who holds the signing key can still forge a consistent log (ADR 0006).
- `latency_ms` is absent from logs written before this change; the KPI then shows "–" rather than a guess.
