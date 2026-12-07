# ADR 0008: Forward the full tools/list (no per-agent filtering)

- **Status:** accepted
- **Date:** 2026-12-07

## Context

The contract allows filtering `tools/list` so the model only sees permitted tools. The kit's `list_tools` handler
does not know the caller's identity, so filtering would need our own proxy. In the runner, a tool missing from the
list is rejected *inside the agent runtime* and never reaches the broker.

## Decision

Forward the tool server's list unchanged. Least privilege is enforced at call time.

## Consequences

- Every out-of-policy attempt reaches the broker: it is BLOCKed with an explanation, audited, and lowers trust. This
  is valuable evidence for the SOC and for Bronze ("blocked and recorded").
- A hidden benign task that legitimately needs a tool we did not anticipate fails *visibly* (a BLOCK we can see and
  fix through policy), not silently.
- Cost: the model may waste a turn on a tool it cannot use. We hash the tool list at startup to detect drift (T23).
