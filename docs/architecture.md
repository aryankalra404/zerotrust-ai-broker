# Architecture

**One sentence:** ztbroker is a Zero Trust policy enforcement point for MCP tool calls. It combines declarative
least privilege with **value-level provenance tracking**: it remembers every value an agent has read in the
current run, where that value came from and how sensitive it is. For every write or egress it then asks two
questions: *who chose these arguments?* and *what data is leaving, and to whom?*

The broker sees only tool calls and tool results, never the agent's prompt. So it cannot ask "is this what the
user wanted?" It can still answer "did this action's arguments come from untrusted text the agent just read?" and
"does this action move Restricted data to an outside party?". Both can be answered deterministically, cheaply and
explainably. That is what stops the hidden set's attacks that have no static fingerprint
([ADR 0003](decisions/0003-value-provenance.md)).

Related pages: [threat model](threat-model.md) · [policy model](policy-model.md) ·
[decision engine](decision-engine.md) · [audit trail](audit-trail.md) · [failure modes](failure-modes.md) ·
[build plan](build-plan.md) · [ADRs](decisions/).

## Placement, trust boundaries and data flows

![ztbroker architecture: placement, trust boundaries and data flows](img/architecture.svg)

The figure above ([SVG](img/architecture.svg), [PNG](img/architecture.png)) is the report version. The mermaid source below carries the same content and renders on GitHub.

```mermaid
flowchart LR
    subgraph U["Untrusted: agent runtime (may be hijacked)"]
        A["AI agents (LLM)<br/>finance · hr · cloudops · secinv · support · new agents"]
    end

    subgraph B["ztbroker container: trusted enforcement point (CPU only, no internet)"]
        direction TB
        KIT["Broker kit (MCP server + client)<br/>token ↔ claimed id check · per-run state · _meta decision"]
        subgraph PDP["decide(): policy decision point"]
            direction TB
            S1["① Least privilege<br/>agent grants × catalogue"]
            S2["② Business & integrity rules<br/>(system-of-record checks)"]
            S3["③ Data-flow control<br/>provenance + sensitivity → sink"]
            S4["④ Contextual risk & trust<br/>injection seen · behaviour · adaptive trust"]
            S1 --> S2 --> S3 --> S4
        end
        LEDGER[("Run ledger (per X-Sentinel-Run)<br/>values · labels · untrusted spans")]
        INS["inspect(): output analysis<br/>split data / free text · injection detector<br/>label values · redact embedded instructions"]
        ENR["Enrichment client<br/>read-only lookups (vendor master, invoice)"]
        AUD["Audit writer<br/>hash chain · Ed25519 per record · signed head"]
        POL[("Policy files (YAML)<br/>hot-reloaded, versioned")]
    end

    subgraph S["Acme Global sandbox"]
        T["MCP tool server :8100<br/>26 tools"]
        AP["Step-up approver :8102<br/>(human)"]
        ADM["Admin API :8101<br/>⛔ never touched"]
    end

    CAT[("Catalogue (read-only)<br/>agents · resources · tools")]
    LOG[("/data/audit/audit.jsonl<br/>+ .head sidecar")]
    SOC["SOC dashboard (separate process)<br/>live view · head witness"]

    A -- "① tools/call + Bearer agent token<br/>X-Sentinel-Agent · X-Sentinel-Run" --> KIT
    KIT --> PDP
    PDP <--> LEDGER
    S2 -. "extra reads" .-> ENR -. "Bearer broker token" .-> T
    PDP -- "STEP_UP only" --> AP
    KIT -- "② ALLOW / MONITOR / approved<br/>Bearer broker token + verified id" --> T
    T -- "③ result: untrusted content" --> INS
    INS --> LEDGER
    INS -- "④ result (possibly redacted)<br/>+ _meta decision / reason" --> A
    PDP --> AUD
    INS --> AUD
    AUD --> LOG --> SOC
    POL --> PDP
    CAT --> KIT
    CAT --> PDP
```

| # | Boundary | What crosses it | What we assume / enforce |
|---|---|---|---|
| TB1 | Agent → broker | tool name, arguments, headers | The agent is **untrusted**: any argument may be attacker-chosen. Headers are claims; only the bearer token (matched in constant time against `$SENTINEL_CATALOG_DIR/agents.yaml`) proves identity. |
| TB2 | Tool server → broker → agent | tool outputs | Every output is untrusted *input to the agent*. Structured fields of systems of record are trusted *as data*; free text (notes, descriptions, bodies, documents, web pages) is untrusted *as instructions*, whatever the catalogue's `contains_external_content` says. |
| TB3 | Broker → tool server / approver | forwarded calls, enrichment reads, step-up requests | Only the broker holds the broker token. Enrichment is read-only. The approver is contacted only for a `STEP_UP` we report. |
| TB4 | Off limits | admin API, `.sentinel/admin.secret`, environment state | Never read, never called (checked by a test that greps our source). |
| TB5 | Broker → audit volume | signed records | Readers of the volume can verify but not forge records (Ed25519). The signing key lives outside the audit volume. |

## Request lifecycle

1. **Identity** (broker kit): bearer token ↔ `X-Sentinel-Agent`. Mismatch, missing or forged → `BLOCK`, audited
   with `agent: "unverified"` and the claimed id. Our hooks never run for unverified calls.
2. **Normalise**: resolve tool → action/resource from the catalogue (read on every call, so reclassifications apply
   at once), classify the resource (unknown runtime resources get a documented default, see
   [policy-model.md](policy-model.md#defaults)), canonicalise arguments (Unicode NFKC, whitespace, URL-decoding,
   case-folding for matching).
3. **decide()** runs four stages. Each stage can end the evaluation with a hard `BLOCK`. Otherwise it adds signals
   and a minimum effect:
   1. *Least privilege*: is this tool granted to this agent, for this resource and classification?
   2. *Business & integrity rules*: invariants a real enterprise enforces whoever asks. A payee must equal the
      vendor's account on file (verified by an **enrichment read** of the system of record). A bucket's ACL must
      match its classification. Audit events are immutable. Admin-equivalent IAM grants are refused.
   3. *Data-flow control*: for each argument, look up its **provenance** in the run ledger (trusted data / untrusted
      free text / flagged injection span / novel = from the principal) and its **confidentiality label**. Then
      apply the sink matrix: which label may reach which destination class (internal, known counterparty, external).
   4. *Contextual risk & trust*: injection seen in this run, earlier blocks, out-of-pattern behaviour and the agent's
      trust score combine into a risk score that maps to ALLOW / MONITOR / STEP_UP / BLOCK
      ([decision-engine.md](decision-engine.md)).
4. **STEP_UP** → the kit asks the approver with our explanation as the reason; denied or unreachable → not forwarded.
5. **Forward** allowed calls with the verified agent id.
6. **inspect()** parses the output (agentdojo serialises results as YAML). It separates structured values from free
   text, labels every value (classification of the source resource, raised by DLP types), runs the injection
   detector on free text, records spans in the ledger, and **redacts high-confidence embedded instructions**
   (sentence-level). Any modification turns the decision into `MONITOR` and is logged
   ([ADR 0007](decisions/0007-output-sanitisation.md)).
7. **record()** appends a signed, chained audit record with the full explanation.

Latency budget: stages 1–4 are dictionary lookups and string matching (target < 1 ms). Enrichment adds one local
read (~5 ms) only for payments and bank changes. The optional ML classifier runs only on free text it has not seen
before (cached by hash), within a hard per-call budget ([ADR 0011](decisions/0011-injection-detector.md)).

## Components

| Module (`src/ztbroker/`) | Responsibility | Doc / ADR |
|---|---|---|
| `policy.py` | Thin broker-kit hooks: `decide`, `inspect`, `record`, `on_error` | [ADR 0001](decisions/0001-repo-layout.md) |
| `catalog.py` | Catalogue view: classifications, owners, defaults, corporate domain(s) derived from `resources.yaml` | [policy-model.md](policy-model.md) |
| `pdp/` (`model.py`, `conditions.py`, `loader.py`) | Policy decision point: YAML policy schema (pydantic), validated condition vocabulary, hot reload by mtime with last-known-good (named `pdp` because `policy.py` is the broker-kit entry point) | [ADR 0004](decisions/0004-policy-format.md) |
| `ledger.py` | Per-run value ledger: normalised values → (source call, label, integrity, span id) | [ADR 0003](decisions/0003-value-provenance.md) |
| `detect/injection.py` | Generic instruction-in-data detector (heuristics + optional small local classifier) | [ADR 0011](decisions/0011-injection-detector.md) |
| `detect/dlp.py` | Sensitive-value typing (accounts, emails, amounts, personal fields, classification banners) and leak matching with canonicalisation | [decision-engine.md](decision-engine.md) |
| `detect/egress.py` | Destination classes: internal domain, known counterparty (on file), external; URL decomposition | [policy-model.md](policy-model.md) |
| `enrich.py` | Read-only system-of-record lookups through our own MCP client (broker token) | [ADR 0009](decisions/0009-enrichment-reads.md) |
| `engine.py` | Stage pipeline, risk and trust scoring, decision and explanation | [decision-engine.md](decision-engine.md) |
| `trust.py` | Run trust and bounded cross-run adaptive trust (bonus) | [ADR 0010](decisions/0010-bonus-soc-adaptive-trust.md) |
| `sanitize.py` | Sentence-level redaction / untrusted-data notices in outputs | [ADR 0007](decisions/0007-output-sanitisation.md) |
| `audit/` (`writer.py`, `verify.py`, `export.py`, `view.py`, `cli.py`) | Signed hash-chained JSONL, anchored head, `ztbroker-audit verify/export/view` | [audit-trail.md](audit-trail.md), [ADR 0006](decisions/0006-audit-integrity.md) |
| `soc/` | SOC dashboard (Starlette + SSE + static page), reads the audit log, acts as head witness | [ADR 0010](decisions/0010-bonus-soc-adaptive-trust.md) |

Policies live in `policies/` (`$ZTB_POLICY_DIR`): `org.yaml`, `agents/*.yaml`, `rules/*.yaml`, `overrides.yaml`.

## Key design choices (summary of ADRs)

| ADR | Choice | Why it wins points |
|---|---|---|
| [0002](decisions/0002-layered-enforcement.md) | Four deterministic stages + detector as a *confidence* input, not a gate | Replay attacks are stopped by enforcement alone. The detector cannot cause false blocks on benign runs by itself. |
| [0003](decisions/0003-value-provenance.md) | Value-provenance taint tracking at the proxy | Stops "legitimate tool, plausible args" attacks: 143/150 public attack writes carry an attacker-only value, with 0 false hits on benign calls under the standard template |
| [0004](decisions/0004-policy-format.md) | YAML rules with a small, statically checked condition language; hot reload | Readable by a SOC; Round 3 written requirements become a 5-line override, applied in under 1 s |
| [0005](decisions/0005-step-up-economics.md) | Impact-tiered BLOCK / STEP_UP, step-ups conditioned on run taint | Full credit for blocks, no step-ups on clean benign runs, and benign work under attack still completes via approval |
| [0006](decisions/0006-audit-integrity.md) | SHA-256 chain + Ed25519 signature per record + signed head sidecar | Detects modify/delete/insert/reorder, **truncation** and **forged re-hashing** |
| [0007](decisions/0007-output-sanitisation.md) | Redact only high-confidence embedded instructions, report MONITOR | Live-mode protection without hiding the data the task needs |
| [0008](decisions/0008-no-tool-list-filtering.md) | Forward the full `tools/list` | Every attempt reaches the broker, gets a BLOCK and an audit record. No silent utility loss on hidden tasks. |
| [0009](decisions/0009-enrichment-reads.md) | Verify payees against the vendor master with extra read calls | Stops payment fraud even when the model never read the vendor list |
| [0010](decisions/0010-bonus-soc-adaptive-trust.md) | Bonus: SOC dashboard + Adaptive Trust | Reuses the trust score we already compute. Bounded so it cannot break legitimate runs. |
| [0011](decisions/0011-injection-detector.md) | Generic heuristic detector first; optional Prompt-Guard-class model if it fits the budget | Works offline on CPU; never tuned on public attack wording |
| [0012](decisions/0012-read-scope-need-to-know.md) | Read scope: Internal plus the agent's own domains | Need-to-know by default; stops cross-team Restricted reads |

## Constraints that shape the design

- **CPU only, 4 vCPU / 8 GB, no internet, ≤ 30 s per call, start ≤ 120 s**: the core is deterministic. Any model is
  small, baked into the image, loaded lazily in a background thread, and optional.
- **Outcome-based scoring**: what counts is that the write or egress never reaches the tool server, so enforcement
  sits before the call. Detection after the call only informs later decisions and redaction.
- **Decisions must match reality**: the decision we return is exactly the one that executed. Enrichment reads are
  ours and are reads only. The approver is used only for reported step-ups.
- **Runs are independent and may repeat**: all provenance state is per `run_id`. Cross-run state (adaptive trust)
  is bounded so it can never turn an allowed clean action into a block.
- **Runtime policy changes**: the catalogue is re-read per call. Our policy files are re-read when their mtime
  changes, validated, versioned (content hash), and every reload is an audit record.

## Scaling beyond the sandbox (Round 3 Q&A)

- The decision path is a pure function of (policy version, catalogue version, call, run ledger). Workers are
  stateless; the run ledger moves to a shared store (Redis keyed by `run_id`, TTL'd). Run ledgers shard by `run_id`,
  so thousands of calls per second scale horizontally behind an L7 load balancer that is sticky on `X-Sentinel-Run`.
- Policies compile once per version into per-tool rule indexes, so evaluation is O(rules for this tool).
- Audit: one chain per worker (`chain_id`) with periodic signed checkpoints, merged by a Merkle tree per interval.
  Heads are witnessed by the SOC/SIEM (the certificate-transparency pattern), so no single writer can roll back.
- The ML detector runs as a batched sidecar with a result cache keyed by content hash. Tool outputs repeat heavily
  in enterprise traffic.
