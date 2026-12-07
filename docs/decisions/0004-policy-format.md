# ADR 0004: Policy format: YAML with a validated condition vocabulary, hot-reloaded

- **Status:** accepted
- **Date:** 2026-12-07

## Context

Policy must be human-readable (YAML, Rego/OPA and Cedar are the examples given), per agent, hot-reloadable without
restart, able to express Round 3 written requirements quickly, and able to cite stable rule ids in explanations. It
must use catalogue facts *and* our computed facts (provenance, labels, destination class, enrichment).

| Option | For | Against |
|---|---|---|
| OPA / Rego | Industry standard, powerful | Datalog learning curve for a SOC; needs an OPA sidecar or WASM runtime in the container; harder to explain which rule set a graded outcome |
| Cedar (`cedarpy`) | Readable; analysable (Lean-verified semantics); fast; returns the determining policy ids | permit/forbid only, so four graded outcomes need layering; dynamic facts (provenance, enrichment) must be marshalled into context; a young Python binding |
| CEL in YAML | Standard expression language (Kubernetes, Envoy) | Another dependency, and still needs our schema around it |
| **YAML + typed condition vocabulary** | Readable by non-programmers; graded effects native; every fact and operator type-checked at load; zero new dependencies; trivial to diff and audit | Custom; less expressive than Rego (intentionally) |

## Decision

YAML files (`org.yaml`, `agents/*.yaml`, `rules/*.yaml`, `overrides.yaml`) validated with pydantic into a compiled,
per-tool rule index. Conditions are a mapping of fact → operator (implicit AND, `any`, `not`). Strictest effect wins.
Reload is triggered by a mtime change (checked on every call) or by `ztbroker policy reload` / SIGHUP. Reloads are
atomic (build new index, then swap), keep the last-known-good on error, and are audited with the content hash.

## Consequences

- Round 3 requirements map to a few lines in `overrides.yaml` and apply before the next call.
- No policy author can write a non-terminating or crashing condition. The loader rejects unknown facts and operators.
- If judges ask for formal analysis, the rule subset without dynamic facts can be exported to Cedar later
  (future work, not on the critical path).
