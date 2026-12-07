# Runtime policy-change drill, 2026-12-08

`uv run python scripts/drill_runtime.py` against a running broker; nothing restarted.

| Change (no restart) | Probe | Before | After | Applied in (ms) |
|---|---|---|---|---|
| Reclassify a Public document as Restricted (catalogue) | cloudops read_document | ALLOW | BLOCK | 24 |
| Onboard a new agent (catalogue, no policy yet) | procurement read_document | BLOCK (token unknown) | MONITOR | 26 |
| Write the new agent's policy (policies/agents) | procurement list_invoices | BLOCK | ALLOW | 32 |
| Payment approval threshold 4900 (org.yaml) | finance create_payment (same task run) | ALLOW (no threshold) | STEP_UP | 35 |
| Written requirement: only HR reads a document (overrides.yaml) | support read_document | ALLOW | BLOCK | 28 |
|   same requirement, the HR agent | hr read_document |  | ALLOW |  |

Policy reloads recorded in the audit log: 4.
