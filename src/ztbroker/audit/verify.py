"""Verify a signed audit log (docs/audit-trail.md §3). Needs only the public key, never a secret.

Checks, in order, stopping at the first problem:
  1. every line parses as a JSON object;
  2. `seq` equals the line index (catches deletions, insertions and reorders before any crypto);
  3. `prev` equals the previous record's `hash`;
  4. `hash` recomputes from `prev` and the canonical record (catches modified records);
  5. `sig` verifies with the trusted key: the pinned key if given, else the key in the `log_start` record;
  6. the signed head sidecar exists, verifies and names the last record (catches truncation).
"""

import json
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from ztbroker.audit.integrity import (
    GENESIS,
    RECORD_DOMAIN,
    b64,
    head_message,
    key_id,
    load_public,
    public_bytes,
    record_hash,
    verify_sig,
)
from ztbroker.audit.writer import head_path


@dataclass
class Result:
    ok: bool
    records: int
    message: str
    key_id: str | None = None
    line: int | None = None  # 1-based line of the first bad record


def _fail(records: int, line: int | None, message: str, kid: str | None = None) -> Result:
    return Result(False, records, message, kid, line)


def verify_log(
    path: Path,
    pinned: Ed25519PublicKey | None = None,
    fingerprint: str | None = None,
    strict: bool = False,
    require_head: bool = True,
) -> Result:
    path = Path(path)
    if not path.exists():
        return _fail(0, None, f"{path}: log file not found")
    lines = path.read_text(encoding="utf-8").splitlines()
    if lines and not lines[-1].strip():
        lines = lines[:-1]
    if not lines:
        return _fail(0, None, "log is empty")
    public = pinned
    kid = key_id(public_bytes(pinned)) if pinned else None
    prev = GENESIS
    last_hash = None
    for index, line in enumerate(lines):
        where = f"line {index + 1}"
        try:
            record = json.loads(line)
        except ValueError as e:
            return _fail(index, index + 1, f"{where}: not valid JSON ({e.msg})", kid)
        if not isinstance(record, dict):
            return _fail(index, index + 1, f"{where}: not a JSON object", kid)
        seq = record.get("seq")
        where = f"seq {seq} ({where})"
        if seq != index:
            return _fail(
                index, index + 1, f"{where}: expected seq {index}; a record was deleted, inserted or moved", kid
            )
        if index == 0:
            if record.get("event") != "log_start" or "public_key" not in record:
                return _fail(0, 1, f"{where}: the log does not start with a signed log_start record", kid)
            try:
                logged = load_public(record["public_key"])
            except ValueError:
                return _fail(0, 1, f"{where}: log_start carries an invalid public key", kid)
            if public is None:
                if strict:
                    return _fail(0, 1, "--strict needs a pinned key (--pubkey or --fingerprint)")
                public, kid = logged, key_id(public_bytes(logged))
            elif b64(public_bytes(public)) != record["public_key"]:
                return _fail(
                    0, 1, f"{where}: log was signed with {record.get('key_id')}, not the pinned key {kid}", kid
                )
            if fingerprint and kid != fingerprint:
                return _fail(0, 1, f"{where}: signing key {kid} does not match the expected fingerprint {fingerprint}")
        if record.get("prev") != prev:
            return _fail(
                index, index + 1, f"{where}: prev does not match the previous record's hash (chain broken)", kid
            )
        digest = record_hash(prev, record)
        if record.get("hash") != digest:
            return _fail(index, index + 1, f"{where}: hash mismatch; the record's content was modified", kid)
        if not verify_sig(public, str(record.get("sig", "")), RECORD_DOMAIN + bytes.fromhex(digest)):
            return _fail(index, index + 1, f"{where}: invalid signature; the record was forged or re-hashed", kid)
        prev = last_hash = digest
    n = len(lines)
    head_file = head_path(path)
    if not head_file.exists():
        if require_head:
            return _fail(n, None, f"head file {head_file.name} missing: truncation cannot be ruled out", kid)
        return Result(True, n, f"OK: {n} records, chain and signatures valid (no head file checked)", kid)
    try:
        head = json.loads(head_file.read_text(encoding="utf-8"))
        head_seq, head_digest = int(head["seq"]), str(head["hash"])
    except (ValueError, KeyError, TypeError):
        return _fail(n, None, f"head file {head_file.name} is unreadable", kid)
    if not verify_sig(public, str(head.get("sig", "")), head_message(head_seq, head_digest)):
        return _fail(n, None, f"head file {head_file.name}: invalid signature (replaced or forged head)", kid)
    if head_seq != n - 1 or head_digest != last_hash:
        if head_seq > n - 1:
            return _fail(
                n, None, f"truncated: the signed head names seq {head_seq} but the log ends at seq {n - 1}", kid
            )
        return _fail(n, None, f"head names seq {head_seq} with a different hash than the log's last record", kid)
    return Result(True, n, f"OK: {n} records, chain, signatures and signed head valid", kid)
