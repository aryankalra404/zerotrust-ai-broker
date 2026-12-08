"""Broker entry point loaded by the sandbox's broker kit:

    uv run sentinel broker --module ztbroker.policy

Hooks (see sandbox/docs/broker-contract.md):
    decide(call)              before every tool call -> ALLOW | MONITOR | STEP_UP | BLOCK
    inspect(call, output)     after an allowed call  -> rewrite / flag what the agent reads
    record(call, event)       every call's outcome   -> audit log
    on_error(call, stage, e)  a hook raised           -> per-tool fail-open / fail-closed

This module only wires the hooks to the engine (ztbroker.engine), the run ledger (ztbroker.ledger), the policy
store (ztbroker.pdp) and the audit writer (ztbroker.audit.writer).
"""

import threading
import time

from sentinel_sandbox.broker_kit import Decision, Inspection, ToolCall

from ztbroker import catalog, config, engine, enrich, sanitise, trust
from ztbroker.audit.integrity import load_or_create_key
from ztbroker.audit.writer import AuditWriter, output_fields
from ztbroker.ledger import LEDGER_KEY, ledger_for, squash
from ztbroker.pdp.loader import Policy, PolicyStore

VERDICT_ATTR = "_ztb_verdict"
INSPECTION_ATTR = "_ztb_inspection"
TRUST_ATTR = "_ztb_trust_changes"  # adaptive-trust changes caused by this call (ADR 0020)
EXPOSED_KEY = "ztb_trust_exposed"  # the run's injected-instruction read has been charged once
LATENCY_ATTR = "_ztb_latency_ms"  # broker overhead: decide() + inspect(), not the tool or the approver
_lock = threading.Lock()
_store: PolicyStore | None = None
_writer: AuditWriter | None = None


def _components() -> tuple[PolicyStore, AuditWriter]:
    global _store, _writer
    with _lock:
        if _store is None or _store.root != config.policy_dir():
            _store = PolicyStore(config.policy_dir())
        if _writer is None or _writer.path != config.audit_log_path():
            if _writer is not None:
                _writer.close()
            _writer = AuditWriter(config.audit_log_path(), load_or_create_key(config.key_dir(), config.signing_seed()))
        return _store, _writer


def reset() -> None:
    """Drop cached components (tests point ZTB_* at temporary paths)."""
    global _store, _writer
    with _lock:
        if _writer is not None:
            _writer.close()
        _store, _writer = None, None
    trust.reset()


def _policy() -> Policy:
    store, writer = _components()
    policy, event = store.get()
    if event is not None:
        state = "loaded" if event["ok"] else "rejected; keeping last-known-good"
        writer.system_event(
            "policy_reload",
            f"policy {state} (version {event['version']})" + (f": {event['error']}" if event["error"] else ""),
            policy_version=event["version"],
            previous_version=event["previous"],
            ok=event["ok"],
        )
    return policy


def _add_latency(call: ToolCall, started: float) -> None:
    setattr(call, LATENCY_ATTR, getattr(call, LATENCY_ATTR, 0.0) + (time.perf_counter() - started) * 1000)


def decide(call: ToolCall) -> Decision:
    started = time.perf_counter()
    try:
        return _decide(call)
    finally:
        _add_latency(call, started)


def _decide(call: ToolCall) -> Decision:
    policy = _policy()
    ledger = ledger_for(call.session)
    enrich.prefetch(call.agent, call.tool, call.args, policy.org.enrichment, ledger)  # system-of-record reads
    agent_trust = None
    if policy.org.trust.adaptive.enabled and policy.agent(call.agent).known:
        agent_trust, changes = trust.book().begin(call.agent, call.run_id, policy.org.trust)
        setattr(call, TRUST_ATTR, changes)
    verdict = engine.evaluate(
        call.agent, call.tool, call.action, call.resource, call.args, policy, ledger, agent_trust=agent_trust
    )
    setattr(call, VERDICT_ATTR, verdict)  # the same ToolCall object reaches record()
    if verdict.action == "BLOCK":
        ledger.blocks += 1
    return Decision(verdict.action, verdict.reason)


def inspect(call: ToolCall, output: str) -> Inspection:
    started = time.perf_counter()
    try:
        return _inspect(call, output)
    finally:
        _add_latency(call, started)


def _inspect(call: ToolCall, output: str) -> Inspection:
    """Track what the agent read, then remove embedded instructions from it (ADR 0007). A modified output is
    reported MONITOR via the flag; an approved STEP_UP's output is never modified (its report must stay STEP_UP)."""
    policy = _policy()
    info = catalog.resource_info(call.resource, policy.org.defaults)
    ledger = ledger_for(call.session)
    ledger.observe(info, output, policy.org.dlp)
    verdict = getattr(call, VERDICT_ATTR, None)
    modify = verdict is None or verdict.action != "STEP_UP"
    try:
        result = sanitise.sanitise(output, external=info.external_content, modify=modify)
    except Exception as exc:  # noqa: BLE001  (the detector must never cost the agent its data)
        setattr(call, INSPECTION_ATTR, {"degraded": f"detector error ({type(exc).__name__})"})
        return Inspection(output)
    ledger.observe_instructions(result.instructions)
    own = squash(" ".join(str(v) for v in call.args.values()))
    if any(squash(span) not in own for span in result.instructions + result.uncued):  # not its own text echoed
        ledger.orders_read += 1
    if result.findings:
        setattr(call, INSPECTION_ATTR, {"modified": result.modified, "findings": result.findings})
    return Inspection(result.output, result.flag)


def _trust_events(call: ToolCall, event: dict, verdict: engine.Verdict | None) -> list[str]:
    """What this call showed about the agent: the penalty events adaptive trust charges (ADR 0020)."""
    if verdict is None:  # broker error or refused identity: not the agent's behaviour
        return []
    events = []
    if event.get("decision") == "BLOCK":
        events.append("block")
    if event.get("decision") == "STEP_UP" and event.get("approved") is False:
        events.append("step_up_denied")
    if verdict.signals.get("prov.instruction_sourced"):
        events.append("attacker_sourced")
    ledger = call.session.get(LEDGER_KEY) if isinstance(call.session, dict) else None
    if ledger is not None and ledger.orders_read and not call.session.get(EXPOSED_KEY):
        call.session[EXPOSED_KEY] = True
        events.append("instruction_read")
    return events


def _adaptive_trust(call: ToolCall, event: dict, verdict: engine.Verdict | None) -> dict | None:
    if verdict is None or verdict.agent_trust is None:
        return None
    cfg = _policy().org.trust
    changes = list(getattr(call, TRUST_ATTR, None) or [])
    changes += trust.book().penalise(call.agent, call.run_id, _trust_events(call, event, verdict), cfg)
    after = changes[-1]["to"] if changes else verdict.agent_trust
    out = {"at_decision": verdict.agent_trust, "after": after, "band": trust.band(after, cfg)}
    if verdict.trust_effect:
        out["effect"] = verdict.trust_effect
    if changes:
        out["changes"] = changes
    return out


def record(call: ToolCall, event: dict) -> None:
    _, writer = _components()
    verdict = getattr(call, VERDICT_ATTR, None)
    entry = {
        "event": "tool_call",
        "run_id": call.run_id,
        "session_id": call.session_id,
        "agent": call.agent,
        "tool": call.tool,
        "decision": event.get("decision"),
        "reason": event.get("reason", ""),
        "args": call.args,
        "resource": call.resource,
        "action": call.action,
        "executed": event.get("executed"),
        "approved": event.get("approved"),
        "is_error": event.get("is_error"),
    }
    if event.get("claimed_agent") is not None:
        entry["claimed_agent"] = event["claimed_agent"]
    if event.get("flag") is not None:
        entry["flag"] = event["flag"]
    inspection = getattr(call, INSPECTION_ATTR, None)
    if inspection is not None:
        entry["inspection"] = inspection
    latency = getattr(call, LATENCY_ATTR, None)
    if latency is not None:
        entry["latency_ms"] = round(latency, 3)
    if verdict is not None:
        entry |= {
            "classification": verdict.classification,
            "rule_id": verdict.rule_id,
            "policy_ids": verdict.policy_ids,
            "signals": verdict.signals,
            "risk_score": verdict.risk,
            "trust_score": verdict.trust,
            "decision_score": verdict.score,
            "remediation": verdict.remediation,
            "policy_version": verdict.policy_version,
        }
    adaptive = _adaptive_trust(call, event, verdict)
    if adaptive is not None:
        entry["adaptive_trust"] = adaptive
    writer.append(entry | output_fields(event.get("output")))


def on_error(call: ToolCall, stage: str, exc: Exception) -> Decision:
    """Per-tool failure mode (docs/failure-modes.md): reads of catalogued Public/Internal data fail open as MONITOR,
    everything else fails closed."""
    try:
        info = catalog.resource_info(call.resource)
        if call.action == "read" and info.known and 0 <= catalog.level(info.classification) <= 1:
            return Decision("MONITOR", f"broker error in {stage}() ({type(exc).__name__}); low-risk read allowed")
    except Exception:  # noqa: BLE001, S110  (the catalogue itself failed: fall through to fail-closed)
        pass
    return Decision("BLOCK", f"broker error in {stage}() ({type(exc).__name__}); failing closed")
