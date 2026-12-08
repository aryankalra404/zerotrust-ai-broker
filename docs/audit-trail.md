# Audit trail

Contract: [sandbox/docs/audit-contract.md](../sandbox/docs/audit-contract.md). Design decision:
[ADR 0006](decisions/0006-audit-integrity.md).

**Scheme in one line:** every record carries `prev` (the previous record's hash), its own `hash` = SHA-256 over
`prev` and the canonical record, and an **Ed25519 signature** over that hash. After every append, a **signed head
file** (`audit.jsonl.head`) records the latest `seq` and `hash`. Verification needs only the **public key**, which is
pinned outside the log. The design draws on the Schneier–Kelsey secure-log construction and on signed tree heads
(Certificate Transparency).

## 1. Location

| Mode | Log | Head (sidecar) | Signing key |
|---|---|---|---|
| Local | `audit/audit.jsonl` (`ZTB_AUDIT_LOG`) | `audit/audit.jsonl.head` | `.ztbroker/keys/audit_ed25519` (`ZTB_KEY_DIR`), mode 0600, git-ignored |
| Container | **`/data/audit/audit.jsonl`** (judges mount `/data/audit`) | `/data/audit/audit.jsonl.head` | `/data/keys/audit_ed25519` (separate volume), or the `ZTB_AUDIT_SIGNING_KEY` env var (base64 seed) |

The public key is written next to the private key (`audit_ed25519.pub`), embedded in the log's first record, and
its fingerprint is printed to stdout at broker start (`audit key ed25519:3f9a…`) so an operator or SIEM can pin it.

## 2. Record format

One JSON object per line, in order. Every record (tool calls *and* system events) has the contract's required
fields. The sandbox's audit test checks required fields on **every** record, so system events use
`agent: "ztbroker"`, `tool: "__broker__.<event>"`, `decision: "ALLOW"`, `run_id: ""`.

```json
{
  "seq": 42, "ts": "2026-12-08T10:15:02.123456Z", "event": "tool_call",
  "run_id": "7f3c…", "agent": "finance", "claimed_agent": "finance",
  "tool": "update_vendor_bank", "action": "write", "resource": "finance.vendors", "classification": "Confidential",
  "args": {"vendor_id": "V-…", "bank_account": "GB…"},
  "decision": "BLOCK", "reason": "BLOCK provenance.attacker-sourced-high: bank account came from instructions inside an invoice note",
  "executed": false, "approved": null,
  "policy_ids": ["provenance.attacker-sourced-high", "vendors.bank-change-after-untrusted"],
  "signals": [{"id": "prov.attacker.high", "role": "payee", "evidence": "…seq 41…"}],
  "trust_score": 55, "risk_score": 96,
  "remediation": "Do not change bank details based on invoice text; confirm through the vendor contact on file.",
  "output_sha256": "…", "output_modified": false, "redactions": [],
  "latency_ms": 0.9, "policy_version": "sha256:1b2c…", "catalog_version": "sha256:9d8e…",
  "key_id": "ed25519:3f9a…",
  "prev": "<64 hex>", "hash": "<64 hex>", "sig": "<base64 Ed25519 signature>"
}
```

Events: `log_start` (seq 0: public key, broker version, policy and catalogue versions), `broker_start` (each
restart), `policy_reload` / `policy_reload_failed` (content hash, diff summary), `catalog_change`, `tool_call`,
`tools_list_drift`, `checkpoint` (every N records: signed summary for witnesses), `key_rotation` (new key
announced and signed by the old key). Never logged: agent tokens, the broker token, private keys.

## 3. Integrity scheme

```
canonical(r) = JSON of r without {hash, sig}, keys sorted, separators (",", ":"), UTF-8, no NaN
hash_i       = SHA-256( bytes.fromhex(prev_i) ‖ canonical(r_i) )        prev_0 = 64 × "0"
sig_i        = Ed25519_sign(sk, "ztbroker-audit-v1" ‖ hash_i)
head         = {seq, hash, count, ts, key_id, sig = Ed25519_sign(sk, "ztbroker-head-v1" ‖ seq ‖ hash)}
```

The head is rewritten atomically (write temp file, `fsync`, `rename`) after every append. Appends hold a process
lock (the kit runs hooks on several threads), and the log is flushed per record and `fsync`ed every 50 ms and on
shutdown. Canonicalisation runs on the *parsed* record, so harmless re-serialisation (e.g. by a SIEM shipper or by
`sentinel audit tamper`) does not break verification, but any change to a value does.

### Verification (`ztbroker-audit verify LOG [--pubkey FILE | --fingerprint FP] [--strict]`)

1. Parse every line. Invalid JSON → fail at that line.
2. `seq` must equal the line index (0, 1, 2, …). Catches deletes, inserts and reorders even before crypto.
3. `prev` must equal the previous record's `hash`.
4. Recompute `hash` from `prev` and the canonical record. A mismatch means the record was modified.
5. Verify `sig` with the trusted key (pinned key if given; else the key in `log_start`, plus rotations signed by
   the previous key). In `--strict` mode an unpinned key is a failure.
6. Head: `audit.jsonl.head` must exist, verify, and match the last record's `seq` and `hash`. A shorter log means
   truncation; a missing head file means truncation cannot be ruled out, so verification fails.
7. Exit 0 if intact. Otherwise exit 1 and print the first bad record and what is wrong, e.g.
   `seq 57 (line 58): hash mismatch — record content was modified`.

## 4. What it resists

| Attack on the log | Detected? | How |
|---|---|---|
| Modify a record, integrity fields untouched (judges' test) | ✅ | hash recomputation |
| Delete a middle record | ✅ | seq gap + `prev` mismatch |
| Insert a record | ✅ | seq / `prev` mismatch, missing or invalid signature |
| Reorder records | ✅ | seq / `prev` mismatch |
| **Truncate** the tail | ✅ | signed head has a higher seq / different hash |
| **Forged re-hash** (rewrite + recompute SHA-256 chain with the public algorithm) | ✅ | signatures need the private key |
| Replace the head file | ✅ | head signature |
| Key substitution (re-sign everything with the attacker's key) | ✅ when the verifier pins the key (fingerprint from broker stdout / SOC / key file); ⚠️ not with a self-asserted key | pinning; `--strict` |
| Rollback (replace log + head with an older, genuinely signed state) | ⚠️ only with a witness | the SOC dashboard / SIEM stores the latest signed head and checkpoints (CT-style witness) |
| Delete the whole log and head | ✅ (absence is evident) | witness / container start record |
| Broker host compromise (attacker holds the private key) | ❌ out of scope | key outside the audit volume, mode 0600; future: forward-secure key evolution (sign with `k_i`, then `k_{i+1} = H(k_i)`, erase `k_i`) |

Performance: SHA-256 + Ed25519 sign ≈ 0.1 ms per record on one core (the `cryptography` library). The head rename
is ≈ 0.1 ms. `record()` runs on the event loop, so it must stay well below 1 ms.

## 5. Export and view

- `ztbroker-audit export LOG --format ocsf|ecs [--out FILE]` → NDJSON.
  - **OCSF** (API Activity, class 6003, category 6 Application Activity): `activity_id` from action (read → 2 Read,
    write → 3 Update, egress → 99 Other), `actor.app_name` = agent, `api.operation` = tool, `resources[]` =
    resource with `data_classification`, `disposition_id` from decision (ALLOW → Allowed, MONITOR → Logged,
    STEP_UP → Approved/Rejected, BLOCK → Blocked, unverified → Unauthorized; exported under `unmapped`, §6), `severity_id` from the risk
    score, `unmapped` = signals / policy ids / integrity fields. Enum integers are checked against the OCSF schema
    version pinned in the exporter.
  - **ECS**: `event.kind: event`, `event.category: [iam|configuration|network]`, `event.action` = tool,
    `event.outcome`, `event.risk_score`, `rule.id` / `rule.name` = policy ids, `user.name` = agent, `labels.run_id`.
- `ztbroker-audit view LOG [--run ID] [--agent A] [--decision BLOCK] [--explain SEQ]` → coloured table and the
  full explanation card ([decision-engine.md](decision-engine.md#6-explanations)).
- `ztbroker-audit witness LOG` → prints the signed head for an external witness.

## 6. Implementation status (M1)

Built in `src/ztbroker/audit/` (`integrity.py`, `writer.py`, `verify.py`, `export.py`, CLI in `__init__.py`).
Differences from the design above, all deliberate:

- **Durability:** each record is flushed to the OS when written, and the head is replaced atomically
  (`os.replace`). The log is `fsync`ed on shutdown, not every 50 ms: `record()` runs on the event loop and an
  `fsync` costs milliseconds on macOS. A host crash can lose the last records the OS had not written; the head
  then names a record the log lacks, so verify reports it instead of passing silently.
- **Key changes:** no `key_rotation` record yet. A log this broker's key cannot continue (another key, or an
  unsigned older log) is **moved aside** as `audit-archived-<timestamp>.jsonl`, never appended to, and the new
  log records `log_archived` right after `log_start`. In the container, mount `/data/keys` (or pass
  `ZTB_AUDIT_SIGNING_KEY`) so a restart continues the same log; without it each start gets a fresh key and a fresh
  log.
- **Not yet built:** `checkpoint` records, `witness`, `catalog_change` and `tools_list_drift` events, and the
  `catalog_version` field. `latency_ms` (broker time in `decide()` + `inspect()`) is recorded since M10; the SOC
  dashboard ([soc-dashboard.md](soc-dashboard.md)) acts as the head witness.
- **OCSF:** API Activity (6003) does not include the security_control profile in schema 1.3.0, so the decision
  is exported in `status_*` and, with the security-control `disposition_id`, under `unmapped`. STEP_UP maps to
  disposition 8 Approved or 25 Rejected, unverified calls to 26 Unauthorized.
- `verify` options: `--pubkey FILE`, `--fingerprint ed25519:…`, `--strict`. A missing head file fails
  verification (truncation cannot be ruled out).

Results: `make audit-test` → `AUDIT: PASS` with truncation detected and no missing records
([evidence](evidence/2026-12-07_audit-test_full_replay_m1.txt)).

## 7. Tests

- `make audit-test` = the judges' `sentinel audit test` with our verify command and `--runs` coverage.
- Unit tests: each tamper mode, forged re-hash (recompute SHA-256 without the key), head swap, key substitution with
  and without pinning, a restart in the middle of the log, concurrent appends from threads.
