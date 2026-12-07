# Policies

Human-readable, per-agent least-privilege policy for the broker. Loaded from `$ZTB_POLICY_DIR` (this directory
by default; `/app/policies` in the container) and **hot-reloaded on change**; each reload is written to the audit
trail.

Format and structure are still being designed: see [docs/policy-model.md](../docs/policy-model.md).

Rules:

- Reference resources, classifications and actions from the catalogue; never hard-code sandbox data
  (record ids, bank accounts, recipients, document ids) or attack wording.
- Every rule has a stable id (e.g. `storage.no-public-buckets`) that decisions and audit records cite.
