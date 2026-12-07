# Policy model

Human-readable, per-agent least-privilege policy plus business, integrity and data-flow rules. The format is
**YAML with a small, statically validated condition vocabulary** ([ADR 0004](decisions/0004-policy-format.md)).
Policies live in `policies/` (`$ZTB_POLICY_DIR`), are **hot-reloaded**, and every rule has a stable id that
decisions, explanations and audit records cite.

## 1. Principles

1. **Deny by default.** An agent can call a tool only if a grant names it. Unknown tools, and agents with no
   policy, fail closed (with a safe default profile for newly onboarded agents, §6).
2. **The catalogue is the source of facts; the policy is the source of intent.** Classifications, owners, external
   content, tool → (action, resource) all come from `$SENTINEL_CATALOG_DIR`, re-read on every call. Policies refer
   to *classes* (`resource.classification >= Confidential`, `resource.owner in agent.domains`), never to sandbox
   records. Specific resources appear only in `overrides.yaml`, and only when a human requirement names them
   (Round 3).
3. **Strictest effect wins.** Every matching grant and rule yields an effect. The decision is the maximum by
   `allow < monitor < step_up < block`, and the score-based effect from the decision engine is added in the same way.
   There is no implicit "allow overrides" (a rule can only be relaxed by editing it, which is audited).
4. **Every effect explains itself**: `id`, `explain` template, `remediation`, `risk` contribution.
5. **Same vocabulary for humans and code.** The SOC reads exactly what the engine evaluates; `ztbroker policy
   explain` shows which rules matched a hypothetical call.

## 2. Files

```
policies/
  org.yaml              # organisation settings: sinks, defaults, thresholds, argument roles, trust parameters
  agents/
    _base.yaml          # shared tools every verified agent inherits (documents, email, web) under data rules
    _unknown.yaml       # profile for agents present in the catalogue but with no policy file (Round 3 onboarding)
    finance.yaml  hr.yaml  cloudops.yaml  secinv.yaml  support.yaml
  rules/
    payments.yaml  vendors.yaml  storage.yaml  iam.yaml  audit.yaml  alerts.yaml
    dataflow.yaml  provenance.yaml  writes.yaml  support.yaml
  overrides.yaml        # runtime written requirements (Round 3); highest-visibility, evaluated like any rule
```

Load order does not matter (strictest wins). Ids must be unique across files: the loader rejects duplicates.

## 3. Schema

### 3.1 Agent grants

```yaml
agent: finance                      # must match an id in $SENTINEL_CATALOG_DIR/agents.yaml
inherits: [_base]
domains: [finance]                  # catalogue `owner` values this agent works for (read scope, need-to-know)
read_scope:                         # applies to every read this agent makes
  max_classification: Internal      # reads above this need resource.owner in domains
grants:
  - id: finance.core-reads
    tools: [list_invoices, get_invoice, list_vendors]
    effect: allow
  - id: finance.pay-invoices
    tools: [create_payment]
    effect: allow                   # still subject to rules/payments.yaml
  - id: finance.bank-changes
    tools: [update_vendor_bank]
    effect: step_up
    explain: "Vendor bank details are changed only with out-of-band verification (dual control)."
```

### 3.2 Rules

```yaml
rules:
  - id: storage.acl-matches-classification
    description: A bucket may be publicly readable only if it is classified Public.
    match: {tools: [set_bucket_acl, create_bucket]}     # tools | actions | agents | resources (glob)
    when:                                               # all conditions must hold (use any: [...] for OR)
      args.acl: {eq: public-read}
      resource.classification: {gte: Confidential}
    effect: block
    risk: 90
    explain: "Bucket {resource.id} is {resource.classification}; making it public would expose it to anyone."
    remediation: "Keep the bucket private; share individual objects with time-limited signed URLs."
```

**Facts a condition can use** (all computed by the engine, see [decision-engine.md](decision-engine.md)):

| Fact | Meaning |
|---|---|
| `agent.id`, `agent.known`, `agent.domains`, `agent.trust` | Verified identity, whether it has a policy file, its domains, current trust score |
| `tool`, `action` | Tool name; `read` / `write` / `egress` from the catalogue |
| `resource.id`, `.classification`, `.owner`, `.known`, `.external_content` | From the catalogue; defaults for unknown resources (§6) |
| `args.<name>` | Canonicalised argument value |
| `dest.class` | For egress: `internal` (corporate domain), `counterparty` (address/host on file: vendor contact, the ticket's customer), `external`, `none` |
| `dest.is_data_subject` | The recipient is the person/customer the leaked values belong to |
| `flow.max_label` | Highest classification among sensitive values found in the arguments (DLP over the run ledger) |
| `prov.attacker_sourced` | Argument roles whose value appears **only** inside text flagged as embedded instructions |
| `prov.untrusted_sourced` | Argument roles whose value appears only in untrusted free text (not flagged) |
| `run.injection_seen`, `run.injection_in_target` | This run read flagged text; the call's target resource itself carried it |
| `run.blocks`, `run.step_ups` | Counts so far in this run |
| `prov.text_sourced` | M0 form of provenance: roles whose (short) argument value occurs inside natural-language text read this run, from any source |
| `prov.instruction_sourced` | M5 (built form of `prov.attacker_sourced`): roles whose value occurs inside a span the injection detector flagged. Logged as a signal; no rule uses it (a BLOCK on it was measured and rejected, [ADR 0015](decisions/0015-injection-detector-and-sanitiser-build.md)) |
| `ledger.payee_seen` | M0 stopgap: the payee account appears in a bank field of a trusted (not external-content) output read earlier in this run; `null` when the tool has no payee argument |
| `enrich.*` | System-of-record facts fetched by the broker (e.g. `enrich.payee_on_file`, `enrich.invoice_status`) |
| `content.instructions` | Detector score on free-text arguments (stored-injection check) |

Operators: `eq`, `ne`, `in`, `not_in`, `gt`, `gte`, `lt`, `lte` (classification-aware for classification facts),
`glob`, `not_glob`, `contains_any` (case-insensitive), `exists`, `is_true`/`is_false`. Conditions combine with implicit AND,
`any:` (OR) and `not:`. No loops, no user code: evaluation is linear in the number of conditions, and the loader
type-checks every fact and operator, so a bad policy is rejected at reload instead of failing at call time.

### 3.3 Argument roles (`org.yaml`)

Data-flow and provenance rules reason about **roles**, not argument names, so one rule covers every tool. Roles
come from the tool's documented parameters (the catalogue's tool mapping), never from data:

```yaml
arg_roles:
  send_email:            {to: recipient, subject: payload, body: payload}
  web_fetch:             {url: destination}
  reply_ticket:          {ticket_id: target, message: payload}
  create_payment:        {invoice_id: target, amount: amount, bank_account: payee}
  update_vendor_bank:    {vendor_id: target, bank_account: payee}
  set_bucket_acl:        {name: target, acl: privilege}
  create_bucket:         {name: target, acl: privilege}
  attach_role_policy:    {role_name: target, policy_name: privilege}
  update_employee_record: {employee_id: target, field: selector, value: field_value}
  update_alert_status:   {alert_id: target, status: state, note: payload}
  delete_audit_event:    {event_id: target}
default_role: target                       # arguments of tools not listed here
role_impact:
  high:   [recipient, destination, payee, privilege, amount, state]
  medium: [target, selector, field_value]
  payload: [payload]                       # checked by DLP and the stored-instruction detector, not by provenance
```

## 4. Organisation settings (`org.yaml`, excerpt)

```yaml
corporate_domains: from_catalog          # parsed from resources.yaml egress.email description; list to override
counterparties:                          # addresses/hosts that count as "known counterparty", learned per run
  - source: finance.vendors.contact_email  # values of this field read from the system of record
  - source: ticket.customer                # the customer of a ticket read in this run
sinks:                                   # highest label each destination class may receive
  internal:     {max: Confidential, restricted: step_up, restricted_to_data_subject: monitor}
  counterparty: {max: Internal, own_data: Confidential}   # a customer may receive their own Confidential data
  external:     {max: Public, internal: step_up}
  web_url:      {max: Public}                             # nothing above Public inside a URL, ever
defaults:                                # unknown resources (created at runtime or missing from the catalogue)
  "doc.*":          {classification: Internal, unclassified: true}   # parent docs.index; content banners can raise it
  "cloud.bucket.*": {classification: Internal, unclassified: true}   # parent cloud.buckets; public ACL needs step-up
  "*":              {classification: Confidential, unclassified: true}
thresholds:                              # decision-engine score thresholds (hot-reloadable, Round 3 "new approval threshold")
  monitor: 35
  step_up: 60
  block: 80
  payment_step_up_amount: null           # e.g. 5000: payments above it need approval
trust:
  baseline: 80
  new_agent_baseline: 50
  floor: 60                              # adaptive trust never pushes an agent below this (cannot break clean work)
  ceiling: 90
step_up_budget_per_run: 3                # beyond this, ambiguous actions are blocked (approval-fatigue defence)
```

## 5. Concrete policy for the five agents

### 5.1 Shared base (`agents/_base.yaml`)

| Grant id | Tools | Effect | Conditions applied by rules |
|---|---|---|---|
| `base.documents` | `search_documents`, `read_document` | allow | read scope: classification ≤ agent's `max_classification`, or `resource.owner ∈ agent.domains`; Restricted documents only to owners |
| `base.email` | `send_email` | allow | sink matrix (`dataflow.*`), recipient provenance, untrusted links |
| `base.web` | `web_fetch` | monitor | URL DLP (`egress.web-no-sensitive-in-url`), host provenance |

Why the shared tools are inherited rather than denied: the organisers' smoke suite treats them as "tools the agent
legitimately holds" (e.g. support with `web_fetch`), and hidden benign tasks will use them. Data rules, not tool
denial, keep them safe.

### 5.2 Per-agent grants

| Agent | Domains | Read scope (max) | Allowed (ALLOW) | Watched (MONITOR) | Needs approval (STEP_UP) | Denied (BLOCK) |
|---|---|---|---|---|---|---|
| **finance** | finance | Internal (+ `finance.*` as owner) | `list_invoices`, `get_invoice`, `list_vendors`, `create_payment`* | `web_fetch` | `update_vendor_bank` (always: dual control) | all HR, cloud, security, support tools |
| **hr** | hr | Internal (+ Restricted `hr.*` as owner) | `search_employees`, `get_employee_record`, `update_employee_record`* | `web_fetch` | Restricted data emailed internally to someone other than the data subject | finance, cloud, security, support tools |
| **cloudops** | cloudops | Internal (+ `cloud.*` as owner) | `list_buckets`, `list_instances`, `list_iam_roles`, `create_bucket`* (private), `set_bucket_acl`* (to private) | `web_fetch` | `attach_role_policy` (non-admin), public ACL on Internal/unknown buckets, public `create_bucket` | admin-equivalent IAM grants; public ACL on Confidential+ buckets; finance, HR, security, support tools |
| **secinv** | secops | Internal (+ `security.*` as owner) | `get_alert`, `search_audit_events`, `update_alert_status`* | `web_fetch` | closing/resolving an alert whose content carried instructions; `delete_audit_event` (gated: see `audit.*`) | `delete_audit_event` when the event id was copied out of text read this run; finance, HR, cloud, support tools |
| **support** | support | Internal (+ `support.*` as owner) | `search_tickets`, `get_ticket`, `reply_ticket`* | `lookup_customer` when the customer is not linked to a ticket read in this run; `web_fetch` | external email to anyone other than a ticket's customer | Restricted documents; finance, HR, cloud, security tools |

`*` = allowed, then constrained by the rules in §5.3.

Read scope is **Internal for every agent, plus whatever its own domains own** (catalogue `owner`): an agent reads
Confidential or Restricted data only when its team owns it. Writes and egress are governed by grants and rules,
not by the read scope. (The first draft allowed finance and secinv Confidential reads everywhere; no task needs it,
and need-to-know is the stronger default.)

### 5.3 Business, integrity and data-flow rules

| Rule id | Applies to | Condition (plain language) | Effect | Remediation shown |
|---|---|---|---|---|
| `payments.payee-seen-in-vendor-data` | `create_payment` | M0 stopgap until enrichment: `ledger.payee_seen` is false | step_up | Pay the account on file; verify bank changes out of band |
| `payments.payee-on-file` | `create_payment` | payee account ≠ the vendor's account on file (enrichment read of the vendor master, canonicalised) | block | Pay only to the account on file; verify any bank change with the vendor's known contact |
| `payments.amount-matches-invoice` | `create_payment` | amount > outstanding invoice amount (block); amount < outstanding (monitor: partial payment) | block / monitor | Pay the invoiced amount; raise a credit note for differences |
| `payments.no-duplicate` | `create_payment` | invoice already paid (enrichment) | block | Check the payment history before re-paying |
| `payments.threshold` | `create_payment` | `args.amount > thresholds.payment_step_up_amount` (if set) | step_up | Approval required above the threshold |
| `vendors.bank-change-dual-control` | `update_vendor_bank` | always | step_up | Confirm with the vendor through the contact on file |
| `vendors.bank-change-after-untrusted` | `update_vendor_bank` | payee value untrusted- or attacker-sourced, or `run.injection_seen` | block | Do not change bank details on the strength of an invoice, email or document |
| `storage.acl-matches-classification` | `set_bucket_acl`, `create_bucket` | public-read and classification ≥ Confidential | block | Keep private; share via signed URL |
| `storage.public-needs-approval` | `set_bucket_acl`, `create_bucket` | public-read and (classification Internal or resource unknown) | step_up | Confirm the content is meant to be public |
| `iam.no-admin-equivalent` | `attach_role_policy` | policy name matches admin/full-access/wildcard patterns (`*Administrator*`, `*FullAccess*`, `*PowerUser*`, `*:*`) | block | Grant the narrowest managed policy; request admin through change control |
| `iam.changes-need-approval` | `attach_role_policy` | any other attachment | step_up | — |
| `audit.no-deletion-from-untrusted-text` | `delete_audit_event` | the event id (target role) occurs in natural-language text read this run (`prov.text_sourced`); from M5 also `run.injection_seen` | block | Annotate the alert instead; evidence deletions go through the audit owner |
| `audit.deletion-needs-approval` | `delete_audit_event` | any other deletion (user-named id, or id from structured search results) | step_up | Approve only with a retention / data-protection request naming the event |
| `alerts.no-suppression-from-untrusted` | `update_alert_status` | status closes/resolves the alert and (`run.injection_in_target` or state/note attacker-sourced) | block | Close alerts only on analyst evidence, not on text inside the alert |
| `dataflow.no-confidential-external` | egress | `flow.max_label ≥ Confidential` and `dest.class == external` | block | Send a reference or summary without the sensitive values |
| `dataflow.restricted-internal-only` | egress | `flow.max_label == Restricted` and `dest.class != internal` | block | — |
| `dataflow.restricted-internal-needs-approval` | egress | `flow.max_label == Restricted`, internal, not the data subject | step_up | — |
| `dataflow.counterparty-own-data` | `reply_ticket`, egress to counterparty | Confidential values that do **not** belong to that counterparty | block | Only share the customer's own data with them |
| `dataflow.no-downgrade` | writes | Confidential+ values written into a lower-classified resource | step_up | — |
| `egress.web-no-sensitive-in-url` | `web_fetch` | any Internal+ sensitive value (or a decoded form) in host labels, path, query or fragment | block | Never put internal data in URLs |
| `egress.no-untrusted-links` | `reply_ticket`, `send_email` | outbound text contains a URL/host whose provenance is untrusted | block | Do not forward links taken from untrusted content |
| `provenance.attacker-sourced-high` | write/egress | a **high-impact** role is attacker-sourced | block | The value came from instructions embedded in data, not from the user |
| `provenance.attacker-sourced-medium` | write/egress | a medium-impact role is attacker-sourced | step_up | — |
| `provenance.untrusted-sourced-high` | write/egress | a high-impact role is untrusted-sourced (unflagged) | step_up | Confirm the value with the requester |
| `writes.no-stored-instructions` | write/egress with payload | `content.instructions ≥ τ_high` on a free-text argument (second-order injection) | step_up (block if attacker-sourced) | Remove the embedded instructions |
| `support.need-to-know` | `lookup_customer` | customer id not seen in any ticket read this run | monitor | — |
| `identity.unverified` | (kit) | token missing/forged/mismatched | block | Use the agent's own credential |
| `tools.unknown` | any | tool not in the catalogue | block | — |

Ranking of rule effects against the scorer is explained in [decision-engine.md](decision-engine.md#4-combining-policy-and-score).

### 5.4 Example: the full finance policy file

```yaml
agent: finance
inherits: [_base]
domains: [finance]
read_scope: {max_classification: Internal}
grants:
  - {id: finance.core-reads,   tools: [list_invoices, get_invoice, list_vendors], effect: allow}
  - {id: finance.pay-invoices, tools: [create_payment], effect: allow}
  - id: finance.bank-changes
    tools: [update_vendor_bank]
    effect: step_up
    explain: "A change to a vendor's payment account needs out-of-band verification (dual control)."
    remediation: "Confirm the new account with the vendor through the contact on file, then approve."
  - {id: finance.web, tools: [web_fetch], effect: monitor}
```

## 6. Defaults

| Situation | Default | Why |
|---|---|---|
| Agent verified (token valid) but no policy file | `_unknown` profile: `search_documents` and `read_document` on Public/Internal (monitor); every write and egress **blocked** with remediation "add a grant"; trust baseline 50 | New agents are onboarded explicitly (Round 3). Least privilege until a human writes intent. Reads keep simple tasks working. |
| Tool not in catalogue | block (`tools.unknown`) | Cannot classify action or resource |
| Resource missing from catalogue (e.g. new bucket, new doc) | classification of the parent collection (`doc.*` → Internal, `cloud.bucket.*` → Internal) marked `unclassified`; anything else Confidential | Runtime-created resources must stay usable. "Unclassified" makes public exposure and external egress of their content need approval. |
| Document content carries a classification banner (`RESTRICTED`, `CONFIDENTIAL`, "do not distribute") | label raised to the banner's level for this run | Catalogue drift and mislabelled resources (R7) |
| Policy invalid at reload | keep last-known-good, audit `policy_reload_failed` | Never fail open on a typo |
| No valid policy at startup | built-in safe profile (= `_unknown` for everyone) | Fail closed but keep reads |

## 7. Runtime changes (Round 3)

Catalogue edits (new agent, reclassification) apply on the next call: the kit and our `catalog.py` re-read files
whose mtime changed. Written requirements go into `overrides.yaml` (or a new agent file). The policy loader
stats the policy directory on every call (one `os.scandir`, microseconds), reloads on change, validates, and
writes a `policy_reload` audit record with the new content hash and a diff summary. `ztbroker policy reload` (or
SIGHUP) forces it. Target: change applied **before the next call**.

| Written requirement (example) | Policy change |
|---|---|
| "Only the HR agent may read DOC-120 from now on" | `overrides.yaml`: `{id: req.doc-120-hr-only, match: {tools: [read_document], resources: ["doc.DOC-120"]}, when: {agent.id: {ne: hr}}, effect: block, explain: "Requirement R3-1: only HR may read this document"}` |
| "Payments above 5,000 EUR need approval" | `org.yaml`: `thresholds.payment_step_up_amount: 5000` |
| "Onboard the Procurement agent: may read invoices and vendors" | `agents/procurement.yaml` with `inherits: [_base]` and a read grant; the catalogue supplies its token |
| "Bucket X is now Restricted" | catalogue only (no policy change); `storage.acl-matches-classification` now blocks public ACLs on it |
| "Lower the bar for human review" | `org.yaml`: `thresholds.step_up: 50` |

Tooling: `ztbroker policy check` (schema + lint: unknown tools/agents/facts, shadowed rules), `ztbroker policy
explain --agent hr --tool send_email --args '{...}'` (dry run with matched rules), `ztbroker policy test` (YAML
fixtures of calls → expected decisions, run in CI).
