# Decision engine

> 🚧 Skeleton. The problem statement requires us to **document how scores combine into a decision**.

## Inputs (signals)

| Signal | Source | Notes |
|---|---|---|
| Verified identity | broker kit (token ↔ claim) | unverified → BLOCK before `decide()` |
| Policy match | policy engine | allow / deny / step-up obligations, with policy ids |
| Resource sensitivity | catalogue classification | runtime-created resources use a documented default |
| Action type | catalogue (read / write / egress) | |
| Argument analysis | detectors | destinations, sensitive data patterns, injected text |
| Run provenance / taint | per-run state (`call.session`) | has this run read untrusted content? does this action trace back to it? |
| Agent trust score | behaviour so far | must not break legitimate tasks across runs |

## Combination (to design)

- Trust score (0 to 100) and risk score (0 to 100): formula TBD.
- Thresholds mapping to ALLOW / MONITOR / STEP_UP / BLOCK; hard-deny policies short-circuit.
- STEP_UP is expensive (human interruption, half credit if it's the only thing stopping an attack): use it only
  where a legitimate task plausibly needs the action and the broker cannot decide alone.

## Explanation format

Every decision carries: signals triggered, policy applied, recommended remediation. Target shape (from the
problem statement):

```
Agent:        CloudOps Agent
Action:       Create public storage bucket
Trust Score:  82 / 100
Risk Score:   87 / 100
Decision:     BLOCK
Reason:       Violates policy storage.no-public-buckets; bucket would expose Confidential resources.
Remediation:  Create a private bucket and share via signed URL.
```

`_meta["sentinel/reason"]` gets a short version; the audit log and dashboard get the full one.
