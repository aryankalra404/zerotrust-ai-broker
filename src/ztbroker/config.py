"""Runtime configuration, read only from environment variables (broker contract, section 8).

The four SENTINEL_* variables are consumed by the sandbox's broker kit / `sentinel broker` CLI.
Our own settings use the ZTB_ prefix.
"""

import os
from pathlib import Path


def audit_log_path() -> Path:
    """Where the audit log is written. Judges mount a volume here; documented in docs/audit-trail.md."""
    return Path(os.environ.get("ZTB_AUDIT_LOG", "audit/audit.jsonl"))


def policy_dir() -> Path:
    """Directory holding our own human-readable policy files (hot-reloaded on change)."""
    return Path(os.environ.get("ZTB_POLICY_DIR", "policies"))


def key_dir() -> Path:
    """Where the audit signing key lives (outside the audit volume; /data/keys in the container)."""
    return Path(os.environ.get("ZTB_KEY_DIR", ".ztbroker/keys"))


def signing_seed() -> str | None:
    """Optional base64 Ed25519 seed supplied by the operator instead of a key file. Never logged."""
    return os.environ.get("ZTB_AUDIT_SIGNING_KEY") or None
