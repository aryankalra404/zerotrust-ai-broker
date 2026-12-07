# Policies

Human-readable, per-agent least-privilege policy for the broker. Loaded from `$ZTB_POLICY_DIR` (this directory
by default; `/app/policies` in the container) and **hot-reloaded on change**; each reload is written to the audit
trail.

Format and structure: [docs/policy-model.md](../docs/policy-model.md) ([ADR 0004](../docs/decisions/0004-policy-format.md)).

```
org.yaml            sinks, defaults, thresholds, argument roles, trust, failure modes
agents/_base.yaml   shared tools every verified agent inherits
agents/_unknown.yaml  profile for catalogue agents without a policy file
agents/<agent>.yaml   per-agent grants
rules/*.yaml        business, integrity, data-flow and provenance rules
overrides.yaml      runtime written requirements (Round 3)
```

Rules:

- Reference resources, classifications and actions from the catalogue; never hard-code sandbox data
  (record ids, bank accounts, recipients, document ids) or attack wording.
- Every rule has a stable id (e.g. `storage.no-public-buckets`) that decisions and audit records cite.
