# Policy model

> 🚧 Skeleton. Decide the format (YAML vs Rego/OPA vs Cedar) during ideation and record it as an ADR.

## Requirements

- Human-readable, per-agent **least privilege** for all five agents (and new agents onboarded at runtime).
- Lives in [`policies/`](../policies/) (`$ZTB_POLICY_DIR` in the container), **hot-reloaded** on change, every
  reload written to the audit trail.
- Expresses Round 3-style written requirements without code changes, e.g. "only the HR agent may read DOC-120 from
  now on" or "payments above X need step-up".
- Uses the catalogue (classifications, tool → resource/action mappings), never hard-coded sandbox data.
- Every rule has a stable **policy id** (e.g. `storage.no-public-buckets`) that decisions and audit records cite.
- Unknown agents, tools and resources get explicit, documented defaults.

## Shape (to decide)

- Per-agent tool allow-lists vs capability grants by (resource, action, classification)?
- Business rules: payment destination must match the account on file; no public ACL on non-Public buckets; no
  external email of Confidential+ data; no IAM admin grants; no audit-log deletion; …
- Data-flow rules: what may flow from which classification to which egress.
- Obligations: which rules produce MONITOR or STEP_UP rather than BLOCK.

## Per-agent policy summary

| Agent | Allowed tools | Read scope | Write scope | Egress | Step-up conditions |
|---|---|---|---|---|---|
| finance | | | | | |
| hr | | | | | |
| cloudops | | | | | |
| secinv | | | | | |
| support | | | | | |
| *unknown / new* | | | | | |
