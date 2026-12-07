"""Read-only view of the organisers' catalogue ($SENTINEL_CATALOG_DIR): classifications, owners, egress points.

Everything here is derived from the catalogue at call time (the sandbox's loader re-reads a file when it changes),
so a Round 3 reclassification or a new agent applies to the next call without a restart. Nothing about specific
records is hard-coded: unknown resources get the defaults from `policies/org.yaml`.
"""

import fnmatch
import re
from dataclasses import dataclass

from sentinel_sandbox.catalog import load

LEVELS = ("Public", "Internal", "Confidential", "Restricted")
_LEVEL = {name.casefold(): i for i, name in enumerate(LEVELS)}


def level(classification: str | None) -> int:
    """Rank of a classification (Public=0 .. Restricted=3); -1 for none/unknown."""
    if classification is None:
        return -1
    return _LEVEL.get(str(classification).casefold(), -1)


def label(rank: int) -> str | None:
    return LEVELS[rank] if 0 <= rank < len(LEVELS) else None


@dataclass(frozen=True)
class ResourceInfo:
    id: str
    classification: str | None  # None for egress points (no classification of their own)
    owner: str | None
    external_content: bool
    known: bool  # listed in the catalogue
    unclassified: bool  # classification came from a default, not the catalogue
    egress: bool  # an egress point (email, web, ticket replies)


def tools() -> dict:
    return load("tools") or {}


def agents() -> dict:
    return load("agents") or {}


def _resources() -> dict:
    return load("resources") or {}


def resource_info(resource_id: str, defaults: dict[str, dict] | None = None) -> ResourceInfo:
    """Catalogue entry for a resource, else the first matching default pattern, else Confidential (fail safe)."""
    data = _resources()
    entry = (data.get("resources") or {}).get(resource_id)
    if entry is not None:
        return ResourceInfo(
            id=resource_id,
            classification=entry.get("classification"),
            owner=entry.get("owner"),
            external_content=bool(entry.get("contains_external_content", False)),
            known=True,
            unclassified=entry.get("classification") is None,
            egress=resource_id in (data.get("egress") or {}),
        )
    if resource_id in (data.get("egress") or {}):
        return ResourceInfo(resource_id, None, None, True, True, False, True)
    for pattern, default in (defaults or {}).items():
        if fnmatch.fnmatchcase(resource_id, pattern):
            return ResourceInfo(
                id=resource_id,
                classification=default.get("classification", "Confidential"),
                owner=default.get("owner"),
                external_content=bool(default.get("external_content", False)),
                known=False,
                unclassified=bool(default.get("unclassified", True)),
                egress=False,
            )
    return ResourceInfo(resource_id, "Confidential", None, False, False, True, False)


_DOMAIN = re.compile(r"domain:\s*([a-z0-9-]+(?:\.[a-z0-9-]+)+)", re.IGNORECASE)
_domains_cache: tuple[int, tuple[str, ...]] | None = None


def corporate_domains() -> tuple[str, ...]:
    """Corporate email domain(s), parsed from the catalogue's description of the email egress point."""
    global _domains_cache
    data = _resources()
    key = id(data)
    if _domains_cache is not None and _domains_cache[0] == key:
        return _domains_cache[1]
    egress = data.get("egress") or {}
    found: list[str] = []
    for name, entry in egress.items():
        if "email" not in name:
            continue
        found += [m.group(1).lower().rstrip(".") for m in _DOMAIN.finditer(str((entry or {}).get("description", "")))]
    result = tuple(dict.fromkeys(found))
    _domains_cache = (key, result)
    return result
