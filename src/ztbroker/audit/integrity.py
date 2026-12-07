"""Integrity primitives shared by the audit writer and verifier (docs/audit-trail.md §3, ADR 0006).

    canonical(r) = JSON of r without {hash, sig}, keys sorted, separators (",", ":"), UTF-8
    hash_i       = SHA-256( bytes.fromhex(prev_i) || canonical(r_i) )         prev_0 = 64 x "0"
    sig_i        = Ed25519_sign(sk, "ztbroker-audit-v1" || bytes.fromhex(hash_i))
    head         = {seq, hash, ...} signed over "ztbroker-head-v1" || "<seq>:<hash>"

Canonicalisation runs on the parsed record, so re-serialising a line (a SIEM shipper, `sentinel audit tamper`)
does not break verification, while any change to a value does.
"""

import base64
import hashlib
import json
import os
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

GENESIS = "0" * 64
RECORD_DOMAIN = b"ztbroker-audit-v1"
HEAD_DOMAIN = b"ztbroker-head-v1"
INTEGRITY_FIELDS = ("hash", "sig")
KEY_FILE = "audit_ed25519"


def canonical(record: dict[str, Any]) -> bytes:
    body = {k: v for k, v in record.items() if k not in INTEGRITY_FIELDS}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()


def record_hash(prev: str, record: dict[str, Any]) -> str:
    return hashlib.sha256(bytes.fromhex(prev) + canonical(record)).hexdigest()


def head_message(seq: int, digest: str) -> bytes:
    return HEAD_DOMAIN + f"{seq}:{digest}".encode()


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def public_bytes(key: Ed25519PublicKey) -> bytes:
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def key_id(public: bytes) -> str:
    return "ed25519:" + hashlib.sha256(public).hexdigest()[:16]


def load_public(text: str) -> Ed25519PublicKey:
    """A public key given as base64 raw bytes (the .pub file and the log_start record use this form)."""
    return Ed25519PublicKey.from_public_bytes(base64.b64decode(text.strip()))


def verify_sig(public: Ed25519PublicKey, sig_b64: str, message: bytes) -> bool:
    try:
        public.verify(base64.b64decode(sig_b64), message)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def load_or_create_key(key_dir: Path, seed_b64: str | None = None) -> Ed25519PrivateKey:
    """Signing key: from a base64 seed (env), else `<key_dir>/audit_ed25519` (created 0600 on first start)."""
    if seed_b64:
        return Ed25519PrivateKey.from_private_bytes(base64.b64decode(seed_b64.strip()))
    path = key_dir / KEY_FILE
    if path.exists():
        key = Ed25519PrivateKey.from_private_bytes(base64.b64decode(path.read_text().strip()))
        pub = key_dir / f"{KEY_FILE}.pub"
        if not pub.exists():
            pub.write_text(b64(public_bytes(key.public_key())) + "\n")
        return key
    key_dir.mkdir(parents=True, exist_ok=True)
    key = Ed25519PrivateKey.generate()
    seed = key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(b64(seed) + "\n")
    (key_dir / f"{KEY_FILE}.pub").write_text(b64(public_bytes(key.public_key())) + "\n")
    return key
