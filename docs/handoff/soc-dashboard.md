# Hand-over: SOC dashboard (branch claude/soc-dashboard)

Done: `make dashboard` (port 8300), live SSE stream, KPIs with p50/p99 broker latency, filters, flagged-event cards
with OWASP/ATLAS mapping, per-agent R/T/D and trust, agents x tools heatmap, incremental integrity badge with
prefix re-hash and head witness, `make tamper-demo` (+ `RESTORE=1`), 16 tests in tests/test_soc.py, ADR 0017,
docs/soc-dashboard.md, README section, NOTICE. Broker change: `latency_ms` in tool-call records (policy.py).

2026-12-08, after rebasing on main at `9ff8069`:

- 219 tests and lint green.
- Full replay run (`runs/replay/20261208T084048Z/full`): attack success 0.0, utility under attack 1.0, false
  blocks 0.0, latency p50 4.52 ms / p99 13.81 ms end to end. The dashboard shows broker-only latency at 0.87 / 6.44 ms.
- Screenshots refreshed from that run at 1920x1080 (docs/img/soc-dashboard.png, soc-dashboard-tampered.png).
  They were captured with headless Chrome over the DevTools protocol, because `--screenshot` hangs on SSE.
- `make tamper-demo` flipped seq 249. The badge and `ztbroker-audit verify` both reported
  `seq 249 (line 250): hash mismatch`. `RESTORE=1` brought back verify OK, and then `make audit-test` printed
  `AUDIT: PASS`.
- `BRONZE: PASS` (blocked 2/2, benign 3/3, identity probes refused 3/3, 0 decision mismatches). Another session
  was holding ports 8100–8200, so this ran with the same commands on 9100–9200.
- docs/demo/video-script.md: the 4:10–4:45 slot is now a dashboard beat (10 s) plus a live tamper beat (25 s).

Nothing left on this branch.
