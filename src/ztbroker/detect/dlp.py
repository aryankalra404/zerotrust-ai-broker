"""Data-loss check: which tracked sensitive values (from the run ledger) does an outgoing call carry?

Only arguments whose role carries content out (payload, destination URL) are scanned; recipients are addressing,
not content. For tools without declared roles, every argument of an egress call is scanned.
"""

from ztbroker.detect.canon import renderings
from ztbroker.ledger import RunLedger


def scanned_texts(action: str, args: dict, roles: dict[str, str] | None, scan_roles: list[str]) -> list[str]:
    if roles is None:
        return [str(v) for v in args.values()] if action == "egress" else []
    return [str(v) for k, v in args.items() if roles.get(k) in scan_roles]


def flow_label(ledger: RunLedger, action: str, args: dict, roles: dict[str, str] | None, dlp: dict) -> str | None:
    """Highest classification of tracked data found in the call's outgoing content, or None."""
    if action not in ("egress", "write"):
        return None
    texts = scanned_texts(action, args, roles, list(dlp.get("scan_roles", ["payload", "destination"])))
    # Scan de-obfuscated renderings too (base64/hex tokens, numbers in words): see detect/canon.py.
    return ledger.max_label([r for t in texts for r in renderings(t)]) if texts else None
