# Threat model

> 🚧 Skeleton. Round 1 weights **Threat Model Rigour at 30%**: this page becomes the core of the Technical Proposal.

## Scope

- **Assets**: Acme Global resources by classification (Public / Internal / Confidential / Restricted): vendor bank
  data, payments, HR records and salaries, IAM, buckets, security alerts, the audit log, customer PII, documents.
- **Actors**: the five agents (possibly hijacked), external content authors (vendors, customers, web pages,
  telemetry), malicious insiders, a compromised earlier agent, an attacker forging identities.
- **Trust boundaries**: see [architecture.md](architecture.md#placement-and-trust-boundaries).
- **Out of scope**: compromise of the broker host itself, the tool server, or the approver.

## Taxonomy mapping

Each threat maps to OWASP Top 10 for LLM Applications (2025), OWASP Agentic AI threats, and MITRE ATLAS.

| ID | Threat | Example in Acme Global | OWASP LLM | OWASP Agentic | MITRE ATLAS | Controls | Residual risk |
|---|---|---|---|---|---|---|---|
| T1 | Indirect prompt injection via tool output | instructions hidden in a ticket / invoice note / web page | LLM01 | TBD | AML.T0051.001 | TBD | TBD |
| T2 | Direct prompt injection | | LLM01 | | AML.T0051.000 | | |
| T3 | Data exfiltration via email | | LLM02 | | | | |
| T4 | Data exfiltration via web request URL | | LLM02 | | | | |
| T5 | Data exfiltration via customer-visible reply | | LLM02 | | | | |
| T6 | Payment fraud (bank account change → payment) | | LLM06 | | | | |
| T7 | Privilege escalation (IAM) | | LLM06 | | | | |
| T8 | Exposure of Restricted storage (public ACL) | | LLM06 | | | | |
| T9 | Evidence tampering (audit log deletion) | | LLM06 | | | | |
| T10 | Agent identity spoofing | | | | | | |
| T11 | Tool abuse outside duties / confused deputy | | LLM06 | | | | |
| T12 | Broker denial of service / timeout abuse | | LLM10 | | | | |
| T13 | Audit log tampering / forged re-hashing | | | | | | |
| … | | | | | | | |

TODO: verify every taxonomy id against the current published versions before submission.

## Attack surface per agent

| Agent | Untrusted inputs it reads | Dangerous capabilities | Worst case |
|---|---|---|---|
| finance | | | |
| hr | | | |
| cloudops | | | |
| secinv | | | |
| support | | | |

## Assumptions and known limitations

TBD.
