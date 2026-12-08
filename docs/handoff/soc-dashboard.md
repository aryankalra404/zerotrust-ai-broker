# Hand-over: SOC dashboard (branch claude/soc-dashboard)

Done: `make dashboard` (port 8300), live SSE stream, KPIs with p50/p99 broker latency, filters, flagged-event cards
with OWASP/ATLAS mapping, per-agent R/T/D and trust, agents x tools heatmap, incremental integrity badge with
prefix re-hash and head witness, `make tamper-demo` (+ `RESTORE=1`), 16 tests in tests/test_soc.py, ADR 0017,
docs/soc-dashboard.md, README section, NOTICE. Broker change: `latency_ms` in tool-call records (policy.py).
Verified: 218 tests and lint green, `make bronze` PASS with the change, live streaming against a running suite,
tamper demo on a 20k-record copy (badge shows `TAMPERED · SEQ n`, restore turns it green).

Next steps:
1. Refresh the screenshots from a full replay run so the latency KPIs show numbers (the current ones come from an
   older log without `latency_ms`, taken before the last column-width tweak):
   `make dashboard` in one terminal, `make suite SUITE=full` in another, then capture 1920x1080 at
   http://127.0.0.1:8300 into docs/img/soc-dashboard.png. For docs/img/soc-dashboard-tampered.png, run
   `make tamper-demo` once the suite has finished, capture, then `make tamper-demo RESTORE=1`.
   (Headless Chrome `--screenshot` never finishes because of SSE; drive it over the DevTools protocol or use a normal browser.)
2. Run `make audit-test` after that full run (the writer is unchanged, so it should still print AUDIT: PASS).
3. Optional: add a 20-second dashboard and tamper beat to docs/demo/video-script.md (4:10–4:45 tamper slot).
