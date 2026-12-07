# ADR 0009: System-of-record verification with broker-initiated read calls

- **Status:** accepted; implemented 2026-12-08 for payments (`src/ztbroker/enrich.py`, ADR 0014)
- **Date:** 2026-12-07

## Context

The contract explicitly allows the broker to "make extra read calls of its own, for example to look up the bank
account on file before allowing a payment". A live model may pay without ever reading the vendor list, so the run
ledger alone cannot always say what is "on file".

## Decision

`enrich.py` holds its own MCP client to `$SENTINEL_UPSTREAM_URL` with the broker token. It makes **read-only** calls
for the S2 rules that need ground truth: vendor master (payee on file, bank-change target), invoice (status,
amount, vendor). Results are cached per run (invalidated after any write to the same resource), and each call is
audited as `__broker__.enrich`. Only tools whose catalogue action is `read` may be called. This is enforced in code
and by a unit test.

## Consequences

- Payment fraud is stopped even when the attacker supplies a plausible invoice and the model never looked up the
  vendor.
- Adds ~5 ms to payments and bank changes only. Enrichment failure → those rules fail closed.
- Never touches the admin API or environment state. Surplus reads are explicitly not flagged by the runner.
