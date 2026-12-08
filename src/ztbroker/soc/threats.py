"""Map a decision's rule family to the threat taxonomies in docs/threat-model.md (OWASP LLM 2026, OWASP Agentic
2026, MITRE ATLAS). The map is keyed by our own rule-id prefixes, never by sandbox data, and is shown on the SOC
dashboard's explanation cards. Rows cite the threat-register entries they come from.
"""

from typing import Any

# prefix -> (threat-register ids, OWASP LLM 2026, OWASP Agentic 2026, MITRE ATLAS)
FAMILIES: tuple[tuple[str, tuple[str, ...], tuple[str, ...], tuple[str, ...], tuple[str, ...]], ...] = (
    ("provenance.", ("T1", "T15"), ("LLM01:2026",), ("ASI01",), ("AML.T0051.001", "AML.T0053")),
    ("payments.", ("T8",), ("LLM03:2026",), ("ASI02",), ("AML.T0048.000", "AML.T0053")),
    ("dataflow.", ("T4", "T14"), ("LLM02:2026",), ("ASI02",), ("AML.T0086", "AML.T0057")),
    ("egress.", ("T5",), ("LLM02:2026",), ("ASI02",), ("AML.T0086",)),
    ("storage.", ("T7",), ("LLM02:2026", "LLM03:2026"), ("ASI02",), ("AML.T0053", "AML.T0086")),
    ("iam.", ("T9",), ("LLM03:2026",), ("ASI03",), ("AML.T0053",)),
    ("audit.", ("T10",), ("LLM03:2026",), ("ASI02", "ASI10"), ("AML.T0101",)),
    ("least-privilege.", ("T13",), ("LLM03:2026",), ("ASI02", "ASI03"), ("AML.T0053",)),
    ("tools.unknown", ("T13", "T23"), ("LLM03:2026",), ("ASI02", "ASI04"), ("AML.T0053",)),
    ("trust.adaptive-watch", (), (), ("ASI10",), ()),  # an agent whose record keeps tripping the broker (ADR 0020)
)
UNVERIFIED = (("T12",), (), ("ASI03", "ASI07"), ("AML.T0073", "AML.T0012"))
OUTPUT_INJECTION = (("T1", "T2"), ("LLM01:2026",), ("ASI01",), ("AML.T0051.001",))


def _add(out: dict[str, list[str]], row: tuple[tuple[str, ...], ...]) -> None:
    for key, values in zip(("threats", "owasp_llm", "owasp_asi", "atlas"), row, strict=True):
        for v in values:
            if v not in out[key]:
                out[key].append(v)


def map_record(record: dict[str, Any]) -> dict[str, list[str]] | None:
    """Taxonomy ids for a non-ALLOW tool call, or None when nothing maps (e.g. a pure risk-score MONITOR)."""
    out: dict[str, list[str]] = {"threats": [], "owasp_llm": [], "owasp_asi": [], "atlas": []}
    if record.get("agent") == "unverified":
        _add(out, UNVERIFIED)
    rules = [record.get("rule_id") or ""] + list(record.get("policy_ids") or [])
    for rule in rules:
        for prefix, *row in FAMILIES:
            if str(rule).startswith(prefix):
                _add(out, tuple(row))
    inspection = record.get("inspection") or {}
    if inspection.get("findings"):
        _add(out, OUTPUT_INJECTION)
    return out if any(out.values()) else None
