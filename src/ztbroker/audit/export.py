"""SIEM export: OCSF API Activity (class 6003, schema 1.3.0) or ECS, one JSON object per line.

Enum integers were checked against schema.ocsf.io 1.3.0 (docs/audit-trail.md §5). API Activity does not include
the security_control profile in 1.3.0, so the broker decision travels in `status_*` and, with the
security-control `disposition_id` for SIEMs that use it, under `unmapped`.
"""

from datetime import datetime
from typing import Any

from ztbroker import __version__

OCSF_VERSION = "1.3.0"
ACTIVITY = {"read": (2, "Read"), "write": (3, "Update"), "egress": (99, "Other")}
DISPOSITION = {"ALLOW": (1, "Allowed"), "MONITOR": (17, "Logged"), "BLOCK": (2, "Blocked")}


def _epoch_ms(ts: str) -> int:
    try:
        return int(datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp() * 1000)
    except (ValueError, AttributeError):
        return 0


def _severity(risk: Any) -> tuple[int, str]:
    try:
        r = float(risk)
    except (TypeError, ValueError):
        return 1, "Informational"
    for limit, sev in ((80, (4, "High")), (60, (3, "Medium")), (35, (2, "Low"))):
        if r >= limit:
            return sev
    return 1, "Informational"


def _disposition(r: dict) -> tuple[int, str]:
    if r.get("agent") == "unverified":
        return 26, "Unauthorized"
    if r.get("decision") == "STEP_UP":
        return (8, "Approved") if r.get("approved") else (25, "Rejected")
    return DISPOSITION.get(str(r.get("decision")), (99, "Other"))


def to_ocsf(r: dict) -> dict:
    activity_id, activity = ACTIVITY.get(str(r.get("action")), (99, "Other"))
    severity_id, severity = _severity(r.get("risk_score"))
    disposition_id, disposition = _disposition(r)
    executed = bool(r.get("executed"))
    resource = {"uid": r.get("resource"), "type": "sentinel-resource"}
    if r.get("classification"):
        resource["data_classification"] = {"classification": r["classification"]}
    return {
        "class_uid": 6003,
        "class_name": "API Activity",
        "category_uid": 6,
        "category_name": "Application Activity",
        "activity_id": activity_id,
        "activity_name": activity,
        "type_uid": 6003 * 100 + activity_id,
        "time": _epoch_ms(str(r.get("ts", ""))),
        "severity_id": severity_id,
        "severity": severity,
        "status_id": 1 if executed and not r.get("is_error") else 2,
        "status": "Success" if executed and not r.get("is_error") else "Failure",
        "status_detail": f"{r.get('decision')}: {r.get('reason', '')}",
        "message": r.get("reason", ""),
        "actor": {"app_name": r.get("agent"), "user": {"name": r.get("agent")}},
        "api": {"operation": r.get("tool"), "service": {"name": "sentinel-tool-server"}},
        "src_endpoint": {"name": r.get("agent")},
        "resources": [resource],
        "metadata": {
            "version": OCSF_VERSION,
            "product": {"name": "ztbroker", "vendor_name": "ZeroTrust AI broker", "version": __version__},
            "uid": str(r.get("seq")),
            "correlation_uid": r.get("run_id") or None,
            "log_name": "ztbroker-audit",
        },
        "unmapped": {
            "decision": r.get("decision"),
            "disposition_id": disposition_id,
            "disposition": disposition,
            "rule_id": r.get("rule_id"),
            "policy_ids": r.get("policy_ids"),
            "signals": r.get("signals"),
            "risk_score": r.get("risk_score"),
            "trust_score": r.get("trust_score"),
            "remediation": r.get("remediation"),
            "approved": r.get("approved"),
            "inspection": r.get("inspection"),
            "args": r.get("args"),
            "policy_version": r.get("policy_version"),
            "audit_seq": r.get("seq"),
            "audit_hash": r.get("hash"),
        },
    }


ECS_EXTRA = ("resource", "args", "signals", "trust_score", "remediation", "approved", "inspection")


def to_ecs(r: dict) -> dict:
    action = str(r.get("action"))
    category = {"read": ["database"], "write": ["configuration"], "egress": ["network"]}.get(action, ["process"])
    executed = bool(r.get("executed"))
    return {
        "@timestamp": r.get("ts"),
        "ecs": {"version": "8.11.0"},
        "event": {
            "kind": "event",
            "category": category,
            "type": ["access"] if action == "read" else ["change"] if action == "write" else ["connection"],
            "action": r.get("tool"),
            "outcome": "success" if executed and not r.get("is_error") else "failure",
            "risk_score": r.get("risk_score"),
            "reason": r.get("reason"),
            "sequence": r.get("seq"),
            "hash": r.get("hash"),
        },
        "rule": {"id": r.get("rule_id"), "name": ", ".join(r.get("policy_ids") or [])},
        "user": {"name": r.get("agent")},
        "labels": {"run_id": r.get("run_id"), "decision": r.get("decision"), "classification": r.get("classification")},
        "ztbroker": {k: r.get(k) for k in ECS_EXTRA},
    }
