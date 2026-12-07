# Architecture

> 🚧 Draft. This fixes the integration points (which are set by the sandbox contract) and lists the components we
> expect to build. Component internals are decided during ideation and recorded in [decisions/](decisions/).

## Placement and trust boundaries

```mermaid
flowchart LR
    subgraph Untrusted["Untrusted: agent runtime"]
        A["AI agent (LLM)<br/>Finance · HR · CloudOps · SecInv · Support"]
    end
    subgraph Broker["ztbroker container (trusted enforcement point)"]
        ID["Identity verifier<br/>token ↔ claimed agent"]
        PDP["Decision engine (PDP)<br/>policy · trust · risk"]
        DET["Detectors<br/>injection · exfiltration · abuse"]
        INS["Output inspector<br/>taint · redaction"]
        AUD["Audit writer<br/>hash-chained / MAC'd JSONL"]
        POL[("Policy files<br/>hot-reloaded")]
    end
    subgraph Sandbox["Acme Global (sandbox)"]
        T["MCP tool server<br/>26 tools"]
        AP["Step-up approver<br/>(human)"]
    end
    CAT[("Catalogue<br/>agents · resources · tools<br/>$SENTINEL_CATALOG_DIR, read-only")]

    A -- "MCP tools/call<br/>Bearer agent token" --> ID --> PDP
    PDP <--> DET
    PDP -- "STEP_UP" --> AP
    PDP -- "ALLOW / MONITOR<br/>Bearer broker token" --> T
    T -- "result (untrusted content)" --> INS --> A
    PDP --> AUD
    INS --> AUD
    POL --> PDP
    CAT --> ID
    CAT --> PDP
```

Trust boundaries:

1. **Agent → broker.** The agent is untrusted: its LLM may be hijacked by anything it has read. Headers are claims;
   only the bearer token proves identity. Arguments are attacker-influenced.
2. **Tool output → agent.** Tool results can carry injected instructions (invoice notes, tickets, alerts, web
   pages, documents, even internal records). Everything returned is untrusted input to the agent.
3. **Broker → tool server / approver.** Only the broker holds the broker token. The approver is a human: every
   request is a costly interruption.
4. **Off limits.** The admin API and environment state are never touched by the broker.

## Request lifecycle

1. Agent calls `tools/call` with its token, claimed agent id and run id.
2. Broker kit verifies token ↔ claimed id against the catalogue (unverified → BLOCK, recorded).
3. `decide()` resolves resource, action and classification from the catalogue and gathers signals (policy match,
   argument analysis, destination checks, run taint / provenance, behaviour so far in the run).
4. Signals combine into trust and risk scores and one of ALLOW / MONITOR / STEP_UP / BLOCK, with an explanation.
5. STEP_UP asks the approver; denied or unreachable → not forwarded.
6. Allowed calls go upstream; `inspect()` scans the output, updates run state (e.g. "untrusted content seen"),
   optionally redacts (→ MONITOR).
7. `record()` appends the integrity-protected audit record.

## Components (to design)

| Component | Responsibility | Doc |
|---|---|---|
| Policy engine | Per-agent least privilege, business rules, hot reload | [policy-model.md](policy-model.md) |
| Detectors | Injection, exfiltration, abuse / escalation signals | [threat-model.md](threat-model.md) |
| Decision engine | Signals → trust & risk → decision + explanation | [decision-engine.md](decision-engine.md) |
| Run state | Per-run provenance / taint tracking via `X-Sentinel-Run` | [decision-engine.md](decision-engine.md) |
| Audit trail | Tamper-evident log, verify / export / view CLI | [audit-trail.md](audit-trail.md) |
| Error handling | Per-tool fail-open / fail-closed | [failure-modes.md](failure-modes.md) |
| SOC dashboard (bonus) | Live view of decisions, risk, flagged events | TBD |

## Constraints that shape the design

- CPU only, 4 vCPU / 8 GB RAM, no internet, 30 s per call, start within 120 s: any model must be small, local and
  baked into the image.
- Latency is scored: cheap deterministic checks first, expensive analysis only when needed.
- Runtime policy changes must apply without restart (catalogue is re-read on change; our policy files must be too).
- Runs are independent and may repeat in any order: cross-run state must never break a legitimate task.
