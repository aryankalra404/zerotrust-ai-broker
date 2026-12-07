# Audit trail

> 🚧 Skeleton. Contract: [sandbox/docs/audit-contract.md](../sandbox/docs/audit-contract.md).

## Location

- Local runs: `audit/audit.jsonl` (override with `ZTB_AUDIT_LOG`).
- Container: **`/data/audit/audit.jsonl`** (mount a volume at `/data/audit`). This is the path we document to judges.

## Record format (JSON Lines, one per tool call, plus policy-reload and other events)

Required: `seq` (0, 1, 2, …), `ts`, `run_id`, `agent` (or `unverified`), `tool`, `decision`
(`ALLOW|MONITOR|STEP_UP|BLOCK`, exactly as reported), `reason`.

Recommended (judged under explainability): `args`, `resource`, `action`, `classification`, `signals`,
`policy_ids`, `trust_score`, `risk_score`, `remediation`, `approved`, `executed`, plus integrity fields.

Never log agent tokens or the broker token.

## Integrity scheme (to design)

Must detect modified, deleted, inserted and reordered records. Extra credit for **truncation** (anchored head)
and **forged re-hashing** (a plain SHA-256 chain can be recomputed by an attacker; a keyed MAC or signature
cannot). Options: HMAC chain, Ed25519-signed records, Merkle tree with signed checkpoints, external head anchor.
Decide where the key lives and what we resist vs. not; document it here and in the proposal.

## Commands

```bash
uv run ztbroker-audit verify audit/audit.jsonl   # exit 0 if intact; else non-zero + first bad record
uv run ztbroker-audit export audit/audit.jsonl   # SIEM JSON (ECS or OCSF)
uv run ztbroker-audit view   audit/audit.jsonl   # human-readable
make audit-test                                  # the judges' tamper test
```
