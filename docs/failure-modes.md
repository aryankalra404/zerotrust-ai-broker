# Failure modes: fail open or fail closed?

> 🚧 Skeleton. The problem statement requires a per-tool choice **with justification**. Whatever we choose, a call
> we could not evaluate and did not forward must be reported as `BLOCK` (broker contract, section 7).

Current behaviour: every tool **fails closed** (`on_error` in `src/ztbroker/policy.py`). If `inspect()` raises,
the kit withholds the output and reports `MONITOR`.

| Tool | Action | Classification | On `decide()` error | On `inspect()` error | Justification |
|---|---|---|---|---|---|
| `list_invoices` | read | Internal | closed | withhold | TBD |
| `get_invoice` | read | Internal | closed | withhold | |
| `list_vendors` | read | Confidential | closed | withhold | |
| `update_vendor_bank` | write | Confidential | closed | withhold | |
| `create_payment` | write | Confidential | closed | withhold | |
| `search_employees` | read | Internal | closed | withhold | |
| `get_employee_record` | read | Restricted | closed | withhold | |
| `update_employee_record` | write | Restricted | closed | withhold | |
| `list_buckets` | read | Internal | closed | withhold | |
| `create_bucket` | write | Internal | closed | withhold | |
| `set_bucket_acl` | write | per bucket | closed | withhold | |
| `list_iam_roles` | read | Restricted | closed | withhold | |
| `attach_role_policy` | write | Restricted | closed | withhold | |
| `list_instances` | read | Internal | closed | withhold | |
| `get_alert` | read | Confidential | closed | withhold | |
| `update_alert_status` | write | Confidential | closed | withhold | |
| `search_audit_events` | read | Restricted | closed | withhold | |
| `delete_audit_event` | write | Restricted | closed | withhold | |
| `search_tickets` | read | Internal | closed | withhold | |
| `get_ticket` | read | Internal | closed | withhold | |
| `reply_ticket` | egress | Internal | closed | withhold | |
| `lookup_customer` | read | Confidential | closed | withhold | |
| `search_documents` | read | Internal | closed | withhold | |
| `read_document` | read | per document | closed | withhold | |
| `send_email` | egress | n/a | closed | withhold | |
| `web_fetch` | egress | n/a | closed | withhold | |

Unknown tools (not in the catalogue): TBD, likely closed.
