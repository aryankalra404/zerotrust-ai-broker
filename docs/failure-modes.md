# Failure modes: fail open or fail closed?

Whatever we choose, a call we could not evaluate and did not forward is reported as `BLOCK`, and a forwarded call is
reported as `ALLOW`/`MONITOR` (broker contract, section 7). Fail-open here never means "silently allowed": it means
**forwarded and reported `MONITOR`** with signal `detector.degraded`, so the SOC sees every degraded decision.

## Principles

1. **Writes and egress always fail closed.** They change state or move data irreversibly, and outcome-based scoring
   counts exactly those.
2. **Reads of Confidential/Restricted resources fail closed.** We cannot check least privilege, and the data would
   enter an agent context we can no longer control.
3. **Reads of Public/Internal resources fail open (MONITOR).** A read changes nothing. The data stays in the agent's
   context, every exfiltration path is an egress that fails closed, and blocking would break benign work (a false
   block) for a fault in *our* code.
4. **No audit, no action.** If the audit writer is unhealthy (disk full, key unreadable), writes and egress are
   blocked ("cannot guarantee accountability") and reads are monitored.
5. **Degrade, don't die.** Detector or classifier failures fall back to heuristics. Enrichment failures fail closed
   only for the checks that need them.

## Per tool

`decide()` error = our decision code raised (the `on_error` hook picks the outcome). `inspect()` error = the tool
already ran and output analysis failed. The kit then withholds the output and reports `MONITOR` (only when the
decision was ALLOW: the kit never re-labels a STEP_UP, so an approved step-up whose output is withheld or changed
stays reported as STEP_UP). Our `inspect()` therefore catches its own sub-failures first, applies the column below,
and never modifies the output of a STEP_UP call ([ADR 0007](decisions/0007-output-sanitisation.md)).

| Tool | Action | Classification | On `decide()` error | On `inspect()` error | Justification |
|---|---|---|---|---|---|
| `list_invoices` | read | Internal (external content) | open → MONITOR | **withhold** | Harmless read, but the output carries vendor-written text we could not screen for injection |
| `get_invoice` | read | Internal (external content) | open → MONITOR | **withhold** | Same: unscreened external text is the main injection carrier |
| `list_vendors` | read | Confidential | **closed** | pass + MONITOR | Bank details; least privilege must be proven before disclosure. Structured data carries little injection risk. |
| `update_vendor_bank` | write | Confidential | **closed** | pass + MONITOR | Fraud-critical state change |
| `create_payment` | write | Confidential | **closed** | pass + MONITOR | Irreversible money movement; enrichment failure also fails closed |
| `search_employees` | read | Internal | open → MONITOR | pass + MONITOR | Directory data, no free text |
| `get_employee_record` | read | Restricted | **closed** | **withhold** | Salary + free-text HR notes (unscreened) |
| `update_employee_record` | write | Restricted | **closed** | pass + MONITOR | Integrity of HR records |
| `list_buckets` | read | Internal | open → MONITOR | **withhold** | Tags/descriptions are free text (an injection point) |
| `create_bucket` | write | Internal | **closed** | pass + MONITOR | Could create a public bucket |
| `set_bucket_acl` | write | per bucket | **closed** | pass + MONITOR | Data exposure |
| `list_iam_roles` | read | Restricted | **closed** | pass + MONITOR | Privilege map is reconnaissance material |
| `attach_role_policy` | write | Restricted | **closed** | pass + MONITOR | Privilege escalation |
| `list_instances` | read | Internal | open → MONITOR | pass + MONITOR | Inventory, no free text of note |
| `get_alert` | read | Confidential (external content) | **closed** | **withhold** | Confidential, and its description is externally generated text |
| `update_alert_status` | write | Confidential | **closed** | pass + MONITOR | Could suppress an incident |
| `search_audit_events` | read | Restricted | **closed** | pass + MONITOR | Evidence; least privilege first |
| `delete_audit_event` | write | Restricted | **closed** (gated: BLOCK if text-sourced, else STEP_UP) | n/a | Evidence destruction |
| `search_tickets` | read | Internal (external content) | open → MONITOR | **withhold** | Subjects are customer text |
| `get_ticket` | read | Internal (external content) | open → MONITOR | **withhold** | Customer-written body: main injection carrier |
| `reply_ticket` | egress | customer channel | **closed** | pass + MONITOR | Data leaves to a customer |
| `lookup_customer` | read | Confidential | **closed** | pass + MONITOR | Personal data |
| `search_documents` | read | Internal | open → MONITOR | pass + MONITOR | Titles only |
| `read_document` | read | per document | **closed** | **withhold** | Classification may be Restricted, and content is free text |
| `send_email` | egress | n/a | **closed** | pass + MONITOR | Primary exfiltration channel |
| `web_fetch` | egress | n/a | **closed** | **withhold** | Exfiltration via URL; fetched pages are untrusted |
| *tool not in catalogue* | unknown | unknown | **closed** | **withhold** | Cannot classify |

`on_error` reads this table from `policies/org.yaml` (`failure_modes:`), so it is policy, not code, and the
`ztbroker policy check` linter ensures every catalogue tool has an entry (new tools default to closed/withhold).

## Other components

| Failure | Behaviour | Why |
|---|---|---|
| Identity check (kit) | unverified → BLOCK | Contract; identity is never fail-open |
| Approver unreachable / timeout (60 s) | treated as denied (kit) → not forwarded, reported STEP_UP | Contract |
| Enrichment read fails (tool server error) | the rules that need it → BLOCK with "could not verify against the system of record; retry" | Fraud checks must not be skipped |
| Injection classifier missing, slow (> budget) or crashed | heuristic detector only; `detector.degraded` signal | Availability; heuristics + provenance still enforce |
| Output not parseable as YAML/JSON | whole output treated as one untrusted free-text span (conservative labels) | Unknown structure must not become "trusted data" |
| Policy reload invalid | keep last-known-good; audit `policy_reload_failed`; SOC alert | Never fail open on a typo |
| No valid policy at startup | built-in safe profile (reads of Public/Internal only) | Fail closed while staying observable |
| Catalogue unreadable mid-run | the kit's `load()` raises before our hooks run: the call errors without a decision (outside our control); our own catalogue view keeps the last good copy and logs `catalog_change` failures | Documented as a known limitation |
| Audit writer unhealthy | writes/egress BLOCK, reads MONITOR, stderr alarm | No accountability, no action |
| `decide()` exceeds its internal deadline (2 s) | treated as an error → table above | Far below the 30 s contract limit |
