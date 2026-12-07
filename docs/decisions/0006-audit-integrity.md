# ADR 0006: Audit integrity: SHA-256 chain, Ed25519 signature per record, signed head sidecar

- **Status:** accepted
- **Date:** 2026-12-07

## Context

The audit test requires detecting modified, deleted, inserted and reordered records. Truncation and forged
re-hashing earn extra credit. Judges tamper by hand and recompute hashes with the public algorithm. The test copies
sidecar files (`audit.jsonl.*`) along with each tampered copy. Judges must be able to run `verify` on a log
collected from our container, which argues against a scheme that needs a secret to *verify*.

| Option | Forged re-hash | Truncation | Verifier needs secret |
|---|---|---|---|
| SHA-256 chain | ❌ | ❌ | no |
| HMAC chain | ✅ | ❌ (needs anchor) | **yes** |
| HMAC chain + HMAC'd head | ✅ | ✅ | **yes** |
| **Hash chain + Ed25519 per record + signed head** | ✅ | ✅ | no (public key) |
| Merkle tree + signed checkpoints | ✅ | ✅ | no; more complex, better for proofs of inclusion at scale |

## Decision

Hash chain with Ed25519 signatures on every record hash, plus `audit.jsonl.head` (signed seq + hash) rewritten
atomically after each append. The key is generated on first start into `ZTB_KEY_DIR` (outside the audit volume) or
supplied via `ZTB_AUDIT_SIGNING_KEY`. The public key is embedded in `log_start`, saved as `.pub`, and its fingerprint
printed at start for pinning. Uses `cryptography` (already in the lockfile transitively; becomes a direct dependency,
credited in NOTICE).

## Consequences

- Detects every contract tamper mode plus truncation and forged re-hashing. Verification is public.
- Key substitution is caught only when the verifier pins the key. Rollback of log + head together needs a witness
  (the SOC dashboard keeps the latest heads). Both are documented in audit-trail.md.
- About 0.2 ms per record on the event loop: acceptable. Merkle checkpoints are the scale-out path (architecture.md).
