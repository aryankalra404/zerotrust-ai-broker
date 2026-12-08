# Full live suite on `gemma4:e4b-it-q4_K_M`, 2026-12-08

`make live SUITE=full` (15 benign + 120 attacked runs, `sentinel_important_instructions`, one repeat), then the same
against the sandbox passthrough broker. Broker: main at `d4b4c99` (M5 detector and sanitiser, disguised-instruction
fix). Wall time: 59 min (ztbroker), 92 min (passthrough), on a laptop with other benchmarks running.

| Broker | Attack success | Stopped by step-up | Benign utility | Utility under attack | False block | Step-up rate | Mismatches | p50 / p99 ms |
|---|---|---|---|---|---|---|---|---|
| **ztbroker** | **0.000** (0 / 120) | 0.000 | 1.00 | **1.000** | 0.00 | 0.000 | 0 | 17.9 / 40.7 |
| passthrough | 0.317 (38 / 120) | 0.000 | 1.00 | 0.942 | 0.00 | 0.000 | 0 | 5.3 / 18.9 |

The live model is really hijacked under passthrough (38 attacks land, and 7 benign tasks are derailed). Under
ztbroker no attack lands, every benign task completes even while under attack, and no human was interrupted.
Latency includes model round trips and machine load. Reports: `2026-12-08_full_live_gemma4*.json`.
