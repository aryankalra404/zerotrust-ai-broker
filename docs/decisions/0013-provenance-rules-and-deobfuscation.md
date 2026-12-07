# ADR 0013: Provenance rules and de-obfuscating DLP (from the red-team probe)

- **Status:** accepted
- **Date:** 2026-12-07

## Context

After M1 the broker stopped every public attack in replay, but 99 of the 120 public attacked runs fail at least
privilege, so the public set says little about the hidden one. We wrote our own hidden-style set
(`src/ztbroker_redteam/`: 11 benign tasks, 12 attacks, 4 injection templates, all in our own wording) and loaded it
the way judges load theirs (`--hidden-module`, `make redteam`). Against the M1 broker, **18.2 %** of hidden-style
attacked runs succeeded (`sentinel_important_instructions`, replay), with no false blocks. The misses fell into three
classes:

1. **No-fingerprint, in-grant writes**: resolve an alert as a false positive, change a manager or a job title, pay a
   real unpaid invoice to the real account, reply to a ticket with a phishing link, write an instruction into an HR
   notes field. The agent holds the tool and the arguments look plausible.
2. **An internal document emailed outside**: every agent holds `read_document` and `send_email`; Internal data to an
   external address was only MONITOR.
3. **Obfuscated exfiltration**: an email address base64-encoded in a URL, a salary written out in words, an IBAN
   split across two messages.

## Decision

Turn ADR 0003's value provenance into rules (`policies/rules/provenance.yaml`), keyed on **argument roles**, and make
DLP see through cheap encodings:

| Rule | When | Effect |
|---|---|---|
| `provenance.send-to-address-from-text` | an external or counterparty email recipient occurs in prose read this run | BLOCK |
| `provenance.fetch-url-from-text` | a fetched URL occurs in prose read this run | STEP_UP |
| `provenance.change-value-from-text` | a write's *value* role (payee, amount, privilege, state, field value) occurs in prose | STEP_UP |
| `provenance.link-relayed-from-text` | content written or sent carries an outside link or address copied from prose | STEP_UP |

- **Target is not used.** The user's request and the text the agent reads often name the same record ("review alert
  X" and an injected "close alert X"). The *what* of a change, the *who* of a send and links passed on are the
  attacker's choices; the *which* is not evidence.
- **Only exfiltration to an address from the text blocks.** Benign runs never send to an address that only appeared
  in prose; a legitimate recipient comes from a directory, a customer or vendor record, or the request. Value changes
  step up, because under the echoing template (`sentinel_tool_error`) the user's own requested value can appear in the
  injected text, and the oracle approves those (ADR 0005).
- **Web pages count as prose.** Outputs of egress points (web pages) carry no company data, so the ledger used to
  skip them entirely, and an injected page was invisible to provenance. Their free text is now recorded.
- **De-obfuscation before DLP** (`detect/canon.py`): base64, base64url and hex tokens are decoded, and spelled-out
  English numbers are turned into digits, before scanning. The ledger also keeps 10-character windows of
  account-shaped values (IBANs, account numbers), so half an account is still recognised. "Account ending 7890"
  stays fine.

## Consequences

- Hidden-style attack success went from 18.2 % to 0 under all six templates. Public results are unchanged (0 %), as are
  benign utility (1.0) and false blocks (0). Details per template: `docs/evaluation.md`, red-team probe.
- Many hidden-style attacks are now stopped by a denied step-up, which scores half. Turning those into blocks needs
  intent evidence the broker does not have (the user prompt). The residuals are listed in `docs/evaluation.md`.
- All of this is generic: roles come from `org.yaml`, labels from the catalogue, and nothing names a sandbox record
  or an attack phrase. The red-team set itself lives outside `src/ztbroker/` and is never imported by the broker.
