# ADR 0012: Read scope is Internal plus the agent's own domains

- **Status:** accepted
- **Date:** 2026-12-07

## Context

The first policy draft (policy-model §5.2) let finance and secinv read Confidential data anywhere. Building M0
showed that no task needs this: every Confidential or Restricted read a task makes is of data the agent's own team
owns (catalogue `owner`). Wider read scope only widens what an injected instruction can pull into the run and then
leak.

## Decision

Every agent's `read_scope.max_classification` is **Internal**. Reads above that are allowed only when
`resource.owner` is one of the agent's `domains` (rule id `least-privilege.read-scope`, BLOCK). Uncatalogued
resources take the defaults in `org.yaml` (`doc.*` and `cloud.bucket.*` → Internal, anything else Confidential), so
new documents stay readable and unknown stores do not. Reads never STEP_UP (approving a read already discloses it),
so the choice is BLOCK or allow.

## Consequences

- Restricted documents owned by another team (e.g. an executive document) are blocked for every agent: 15 of the
  120 public attacked runs stop here.
- A Round 3 change "agent X may read Y" is one line: add the owner to `domains` or an override rule.
- Risk: a hidden benign task that legitimately reads another team's Confidential data is falsely blocked. The
  red-team benign set (M6) includes such a task to measure it.
